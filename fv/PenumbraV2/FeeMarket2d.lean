namespace PenumbraV2.FeeMarket2d

/-- Discrete privacy-preserving fee tiers mirroring `crates/pq/pq-pool/src/fee_market.rs`. -/
inductive PqFeeTier where
  | low
  | medium
  | high
  deriving DecidableEq, Repr

/-- Percent multiplier (`100` = `1.0x`, `110` = `1.1x`, `125` = `1.25x`). -/
def PqFeeTier.multiplierBps : PqFeeTier → Nat
  | .low => 100
  | .medium => 110
  | .high => 125

/-- Clamp `x` into `[lo, hi]`. -/
def clampNat (x lo hi : Nat) : Nat :=
  Nat.min (Nat.max x lo) hi

/-- Ceiling division by 100 matching `base.saturating_mul(mult).div_ceil(100)`. -/
def divCeil100 (x : Nat) : Nat :=
  (x + 99) / 100

/-- Base fee in `uUM` for `(proveSlots, daKib)` at current per-unit axis prices. -/
def baseFeeUm (provePrice daPrice proveSlots daKib : Nat) : Nat :=
  proveSlots * provePrice + daKib * daPrice

/-- Tier-adjusted quote in `uUM`. -/
def quoteFeeUm (provePrice daPrice proveSlots daKib : Nat) (tier : PqFeeTier) : Nat :=
  divCeil100 (baseFeeUm provePrice daPrice proveSlots daKib * tier.multiplierBps)

/-- Pure integer single-axis EIP-1559 update rule mirroring `step_axis_price`. -/
def stepAxisPrice
    (price used target maxCap minPrice maxPrice denom : Nat) : Nat :=
  if target = 0 ∨ denom = 0 ∨ minPrice > maxPrice then
    clampNat price (Nat.min minPrice maxPrice) maxPrice
  else
    let cur := clampNat price minPrice maxPrice
    let usedClamped := Nat.min used (maxCap * 4)
    if usedClamped = target then
      cur
    else if usedClamped > target then
      let excess := usedClamped - target
      let delta := Nat.max ((cur * excess) / (target * denom)) 1
      clampNat (cur + delta) minPrice maxPrice
    else
      let deficit := target - usedClamped
      let rawDelta := (cur * deficit) / (target * denom)
      let delta := if rawDelta = 0 ∧ cur > minPrice then 1 else rawDelta
      clampNat (cur - delta) minPrice maxPrice

structure FeeState where
  provePrice : Nat
  daPrice : Nat
  targetProve : Nat
  maxProve : Nat
  targetDa : Nat
  maxDa : Nat
  minProve : Nat
  maxProvePrice : Nat
  minDa : Nat
  maxDaPrice : Nat
  denom : Nat

/-- Simultaneous independent update of both axes (`prove_slots` × `da_kib`). -/
def stepBlock (st : FeeState) (usedProve usedDa : Nat) : FeeState :=
  { st with
    provePrice :=
      stepAxisPrice st.provePrice usedProve st.targetProve st.maxProve
        st.minProve st.maxProvePrice st.denom
    daPrice :=
      stepAxisPrice st.daPrice usedDa st.targetDa st.maxDa
        st.minDa st.maxDaPrice st.denom }

private theorem clampNat_ge_lo {x lo hi : Nat} (hle : lo ≤ hi) :
    lo ≤ clampNat x lo hi := by
  unfold clampNat
  exact Nat.le_min.mpr ⟨Nat.le_max_right x lo, hle⟩

private theorem clampNat_le_hi {x lo hi : Nat} :
    clampNat x lo hi ≤ hi := by
  unfold clampNat
  exact Nat.min_le_right (Nat.max x lo) hi

private theorem clampNat_ge_of_ge {x y lo hi : Nat} (_hlo : lo ≤ x) (hhi : x ≤ hi) (hxy : x ≤ y) :
    x ≤ clampNat y lo hi := by
  unfold clampNat
  exact Nat.le_min.mpr ⟨Nat.le_trans hxy (Nat.le_max_left y lo), hhi⟩

private theorem clampNat_le_of_le {x y lo hi : Nat} (hlo : lo ≤ x) (_hhi : x ≤ hi) (hyx : y ≤ x) :
    clampNat y lo hi ≤ x := by
  unfold clampNat
  exact Nat.le_trans (Nat.min_le_left (Nat.max y lo) hi) (Nat.max_le.mpr ⟨hyx, hlo⟩)

private theorem clampNat_eq_self {x lo hi : Nat} (hlo : lo ≤ x) (hhi : x ≤ hi) :
    clampNat x lo hi = x :=
  Nat.le_antisymm
    (clampNat_le_of_le hlo hhi (Nat.le_refl x))
    (clampNat_ge_of_ge hlo hhi (Nat.le_refl x))

/-- Bounds preservation (lower): next axis price is always `>= minPrice`. -/
theorem stepAxisPrice_ge_min
    (price used target maxCap minPrice maxPrice denom : Nat)
    (hle : minPrice ≤ maxPrice) :
    minPrice ≤ stepAxisPrice price used target maxCap minPrice maxPrice denom := by
  unfold stepAxisPrice
  split
  · have hmin : Nat.min minPrice maxPrice = minPrice := by
      simp only [Nat.min_def]; split <;> omega
    rw [hmin]
    exact clampNat_ge_lo hle
  · dsimp only
    split
    · exact clampNat_ge_lo hle
    · split
      · exact clampNat_ge_lo hle
      · exact clampNat_ge_lo hle

/-- Bounds preservation (upper): next axis price is always `<= maxPrice`. -/
theorem stepAxisPrice_le_max
    (price used target maxCap minPrice maxPrice denom : Nat) :
    stepAxisPrice price used target maxCap minPrice maxPrice denom ≤ maxPrice := by
  unfold stepAxisPrice
  split
  · exact clampNat_le_hi
  · dsimp only
    split
    · exact clampNat_le_hi
    · split
      · exact clampNat_le_hi
      · exact clampNat_le_hi

/-- Upward monotonicity: when clamped usage exceeds `target`, price never drops. -/
theorem stepAxisPrice_monotone_up
    (price used target maxCap minPrice maxPrice denom : Nat)
    (hTarget : 0 < target)
    (hDenom : 0 < denom)
    (hMin : minPrice ≤ price)
    (hMax : price ≤ maxPrice)
    (hOver : Nat.min used (maxCap * 4) > target) :
    price ≤ stepAxisPrice price used target maxCap minPrice maxPrice denom := by
  have hle : minPrice ≤ maxPrice := Nat.le_trans hMin hMax
  unfold stepAxisPrice
  have hNoGuard : ¬ (target = 0 ∨ denom = 0 ∨ minPrice > maxPrice) := by omega
  simp only [hNoGuard, ↓reduceIte]
  rw [clampNat_eq_self hMin hMax]
  have hNe : Nat.min used (maxCap * 4) ≠ target := by omega
  simp only [hNe, hOver, ↓reduceIte]
  exact clampNat_ge_of_ge hMin hMax (Nat.le_add_right price _)

/-- Downward monotonicity: when clamped usage is below `target`, price never rises. -/
theorem stepAxisPrice_monotone_down
    (price used target maxCap minPrice maxPrice denom : Nat)
    (hTarget : 0 < target)
    (hDenom : 0 < denom)
    (hMin : minPrice ≤ price)
    (hMax : price ≤ maxPrice)
    (hUnder : Nat.min used (maxCap * 4) < target) :
    stepAxisPrice price used target maxCap minPrice maxPrice denom ≤ price := by
  have hle : minPrice ≤ maxPrice := Nat.le_trans hMin hMax
  unfold stepAxisPrice
  have hNoGuard : ¬ (target = 0 ∨ denom = 0 ∨ minPrice > maxPrice) := by omega
  simp only [hNoGuard, ↓reduceIte]
  rw [clampNat_eq_self hMin hMax]
  have hNe : Nat.min used (maxCap * 4) ≠ target := by omega
  have hNotGt : ¬ (Nat.min used (maxCap * 4) > target) := by omega
  simp only [hNe, hNotGt, ↓reduceIte]
  exact clampNat_le_of_le hMin hMax (Nat.sub_le price _)

/-- Strict 2D decoupling: `provePrice` is independent of `usedDa`, and `daPrice` is independent
    of `usedProve`. -/
theorem stepBlock_axes_decoupled
    (st : FeeState) (usedProve1 usedProve2 usedDa1 usedDa2 : Nat) :
    (stepBlock st usedProve1 usedDa1).provePrice = (stepBlock st usedProve1 usedDa2).provePrice ∧
    (stepBlock st usedProve1 usedDa1).daPrice = (stepBlock st usedProve2 usedDa1).daPrice := by
  constructor <;> rfl

/-- Discrete tier quote ordering: `baseFeeUm ≤ low ≤ medium ≤ high`. -/
theorem tier_quotes_ordered (provePrice daPrice proveSlots daKib : Nat) :
    let base := baseFeeUm provePrice daPrice proveSlots daKib
    base ≤ quoteFeeUm provePrice daPrice proveSlots daKib .low ∧
    quoteFeeUm provePrice daPrice proveSlots daKib .low ≤
      quoteFeeUm provePrice daPrice proveSlots daKib .medium ∧
    quoteFeeUm provePrice daPrice proveSlots daKib .medium ≤
      quoteFeeUm provePrice daPrice proveSlots daKib .high := by
  dsimp only
  unfold quoteFeeUm divCeil100
  dsimp only [PqFeeTier.multiplierBps]
  omega

end PenumbraV2.FeeMarket2d
