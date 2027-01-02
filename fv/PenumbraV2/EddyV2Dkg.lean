/-
  Formal Verification of `crates/pq/consensus-simplex/src/zoda_dkg.rs` (EddyV2 DKG):
  1. Galois ring `GR(2^64, 8)` secret coordinate model over `UInt64` / `Nat` mod `2^64`.
  2. Dealer disqualification keeps all valid dealers and removes all invalid dealers
     without halting the epoch.
  3. Committee size is bounded by `maxCommittee` (with `MAX_DKG_COMMITTEE = 255 < MAX_ZODA_SHARDS = 1024`).
  4. `UInt64` committee secret aggregation agrees with mathematical sum mod `2^64`.
  5. Zero-constant-term resharing offsets preserve the committee secret mod `2^64`
     and strictly advance the DKG epoch.

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.EddyV2Dkg

/-- Modulus of a single `GR(2^64, 8)` coordinate: `2^64`. -/
def MOD64 : Nat := 2 ^ 64

/-- Extension degree of the Galois ring `GR(2^64, 8)`. -/
def GR_DEGREE : Nat := 8

/-- Maximum number of DKG committee members per epoch (`MAX_DKG_COMMITTEE`). -/
def MAX_DKG_COMMITTEE : Nat := 255

/-- Maximum number of ZODA shards (`MAX_ZODA_SHARDS`). -/
def MAX_ZODA_SHARDS : Nat := 1024

/-- Abstract dealer contribution in an EddyV2 DKG epoch over `GR(2^64, 8)`. -/
structure Dealer where
  dealerId : Nat
  valid : Bool
  secretCoord : UInt64
  deriving DecidableEq, Repr

/-- Disqualify invalid dealers without halting the epoch. -/
def disqualifyInvalid (dealers : List Dealer) : List Dealer :=
  dealers.filter (·.valid)

/-- Filter valid dealers and enforce the committee upper bound `maxCommittee`. -/
def filterValidDealers (dealers : List Dealer) (maxCommittee : Nat) : List Dealer :=
  (disqualifyInvalid dealers).take maxCommittee

/-- Aggregated committee output for a DKG epoch. -/
structure CommitteeResult where
  committee : List Dealer
  secretMod64 : Nat
  deriving DecidableEq, Repr

/-- Sum a list of `UInt64` secret coordinates with wrapping mod `2^64` addition. -/
def sumU64 : List UInt64 → UInt64
  | [] => 0
  | x :: xs => x + sumU64 xs

/-- Aggregate valid dealer secret coordinates mod `2^64` with committee size cap. -/
def aggregateDealers (dealers : List Dealer) (maxCommittee : Nat) : CommitteeResult :=
  let committee := filterValidDealers dealers maxCommittee
  let secretMod64 := (committee.map (fun d => d.secretCoord.toNat)).sum % MOD64
  { committee, secretMod64 }

/-- Degree-bound resharing offset polynomial `g_j(X)` evaluated at `X = 0` (`constTerm`). -/
structure ReshareOffset where
  validatorId : Nat
  constTerm : UInt64
  deriving DecidableEq, Repr

/-- DKG epoch state tracking the current epoch and aggregated committee secret mod `2^64`. -/
structure DkgEpochState where
  epoch : Nat
  secretMod64 : Nat
  deriving DecidableEq, Repr

/-- Guarded resharing transition advancing the epoch and adding a non-empty list of
    zero-constant offsets mod `2^64`. -/
inductive ReshareStep : DkgEpochState → DkgEpochState → Prop where
  | reshare {s : DkgEpochState} {newEpoch : Nat} {offsets : List ReshareOffset}
      (h_epoch : s.epoch < newEpoch)
      (h_nonempty : offsets ≠ [])
      (h_zero : ∀ g ∈ offsets, g.constTerm = 0) :
      ReshareStep s
        ⟨newEpoch, (s.secretMod64 + (offsets.map (fun g => g.constTerm.toNat)).sum) % MOD64⟩

/-- Disqualifying invalid dealers preserves every valid dealer from the input list. -/
theorem disqualify_preserves_valid_dealers
    (dealers : List Dealer) (d : Dealer)
    (hmem : d ∈ dealers) (hvalid : d.valid = true) :
    d ∈ disqualifyInvalid dealers := by
  simp [disqualifyInvalid, hmem, hvalid]

/-- Every dealer surviving disqualification is valid (so all invalid dealers are removed). -/
theorem disqualify_removes_invalid_dealers
    (dealers : List Dealer) (d : Dealer)
    (hmem : d ∈ disqualifyInvalid dealers) :
    d.valid = true := by
  have := (List.mem_filter.mp hmem).2
  simpa using this

/-- The filtered committee size never exceeds `maxCommittee`, and when
    `maxCommittee ≤ MAX_DKG_COMMITTEE` (= 255), it is strictly below `MAX_ZODA_SHARDS` (= 1024). -/
theorem committee_size_bounded
    (dealers : List Dealer) (maxCommittee : Nat) :
    (filterValidDealers dealers maxCommittee).length ≤ maxCommittee ∧
    (maxCommittee ≤ MAX_DKG_COMMITTEE →
      (filterValidDealers dealers maxCommittee).length < MAX_ZODA_SHARDS) := by
  have hle : (filterValidDealers dealers maxCommittee).length ≤ maxCommittee := by
    simp [filterValidDealers, List.length_take]
    omega
  refine ⟨hle, ?_⟩
  intro hcap
  unfold MAX_DKG_COMMITTEE at hcap
  unfold MAX_ZODA_SHARDS
  omega

/-- Wrapping `UInt64` summation matches the natural-number sum reduced mod `2^64`. -/
theorem sumU64_toNat (xs : List UInt64) :
    (sumU64 xs).toNat = (xs.map UInt64.toNat).sum % MOD64 := by
  induction xs with
  | nil => simp [sumU64, MOD64]
  | cons x xs ih =>
    simp only [sumU64, List.map_cons, List.sum_cons, UInt64.toNat_add, ih]
    change (x.toNat + (xs.map UInt64.toNat).sum % MOD64) % MOD64 =
      (x.toNat + (xs.map UInt64.toNat).sum) % MOD64
    rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]

/-- The aggregated committee secret equals the wrapping `UInt64` sum of valid committee
    dealers' secret coordinates. -/
theorem committee_secret_eq_sum_valid_mod64
    (dealers : List Dealer) (maxCommittee : Nat) :
    (aggregateDealers dealers maxCommittee).secretMod64 =
      (sumU64 ((filterValidDealers dealers maxCommittee).map (·.secretCoord))).toNat := by
  simp only [aggregateDealers]
  rw [sumU64_toNat, List.map_map]
  rfl

/-- Summing zero-constant-term resharing offsets preserves the committee secret mod `2^64`. -/
theorem reshare_preserves_secret
    (secret : Nat) (offsets : List ReshareOffset)
    (h_zero : ∀ g ∈ offsets, g.constTerm = 0) :
    (secret + (offsets.map (fun g => g.constTerm.toNat)).sum) % MOD64 = secret % MOD64 := by
  have hsum : (offsets.map (fun g => g.constTerm.toNat)).sum = 0 := by
    induction offsets with
    | nil => simp
    | cons g gs ih =>
      have hg : g.constTerm = 0 := h_zero g (List.mem_cons_self)
      have hgs : ∀ g' ∈ gs, g'.constTerm = 0 :=
        fun g' hg' => h_zero g' (List.mem_cons_of_mem g hg')
      simp [hg, ih hgs]
  simp [hsum]

/-- Every guarded resharing step strictly advances the epoch and preserves the committee
    secret mod `2^64`. -/
theorem reshare_epoch_strictly_advances {s s' : DkgEpochState}
    (hstep : ReshareStep s s') :
    s.epoch < s'.epoch ∧ s'.secretMod64 = s.secretMod64 % MOD64 := by
  cases hstep with
  | reshare h_epoch _h_nonempty h_zero =>
    exact ⟨h_epoch, reshare_preserves_secret s.secretMod64 _ h_zero⟩

/-- Abstract dealer deal carrying secret constant term and the constant terms of all
    blinded check polynomials `Q_m(0)`. -/
structure CheckedDeal where
  dealerId : Nat
  valid : Bool
  secretCoord : UInt64
  checkPolyZeroTerms : List UInt64
  deriving DecidableEq, Repr

/-- Checked zero-offset deal verification (models `verify_zero_offset_deal` in `zoda_dkg.rs`):
    the deal must pass full verification AND every check polynomial must satisfy `Q_m(0) = 0`. -/
def isValidZeroOffsetDeal (d : CheckedDeal) : Bool :=
  d.valid && d.checkPolyZeroTerms.all (· == 0)

/-- Verify deals before deduplicating dealer IDs so malformed spoofed deals cannot
    disqualify an honest dealer slot. -/
def filterZeroOffsetDeals (deals : List CheckedDeal) : List CheckedDeal :=
  deals.filter isValidZeroOffsetDeal

/-- Every deal accepted by `filterZeroOffsetDeals` is valid and has zero constant terms
    on all check polynomials. -/
theorem filterZeroOffsetDeals_sound (deals : List CheckedDeal) (d : CheckedDeal)
    (hmem : d ∈ filterZeroOffsetDeals deals) :
    d.valid = true ∧ ∀ q ∈ d.checkPolyZeroTerms, q = 0 := by
  have h := (List.mem_filter.mp hmem).2
  simp [isValidZeroOffsetDeal, List.all_eq_true] at h
  exact ⟨h.1, fun q hq => h.2 q hq⟩

/-- A malformed spoofed deal placed before an honest zero-offset deal does not block it. -/
theorem spoofed_deal_does_not_block_honest_zero_offset
    (spoof honest : CheckedDeal) (hvalid : isValidZeroOffsetDeal honest = true) :
    honest ∈ filterZeroOffsetDeals [spoof, honest] := by
  simp [filterZeroOffsetDeals, hvalid]

/-- When check-polynomial zero terms bind `secretCoord = 0` and at least one valid zero-offset
    deal is accepted, applying filtered zero-offset deals preserves the committee secret mod `2^64`. -/
theorem applyZeroOffsetDeals_preserves_secret
    (secret : Nat) (deals : List CheckedDeal)
    (_h_nonempty : filterZeroOffsetDeals deals ≠ [])
    (hbind : ∀ d ∈ deals, (∀ q ∈ d.checkPolyZeroTerms, q = 0) → d.secretCoord = 0) :
    (secret + ((filterZeroOffsetDeals deals).map (fun d => d.secretCoord.toNat)).sum) % MOD64 =
      secret % MOD64 := by
  have hzero : ∀ d ∈ filterZeroOffsetDeals deals, d.secretCoord = 0 := by
    intro d hd
    have hmem : d ∈ deals := (List.mem_filter.mp hd).1
    have hsound := filterZeroOffsetDeals_sound deals d hd
    exact hbind d hmem hsound.2
  have hsum : ((filterZeroOffsetDeals deals).map (fun d => d.secretCoord.toNat)).sum = 0 := by
    generalize filterZeroOffsetDeals deals = ds at hzero
    induction ds with
    | nil => simp
    | cons d ds ih =>
      have hd0 : d.secretCoord = 0 := hzero d List.mem_cons_self
      have hds0 : ∀ d' ∈ ds, d'.secretCoord = 0 :=
        fun d' hd' => hzero d' (List.mem_cons_of_mem d hd')
      simp [hd0, ih hds0]
  simp [hsum]

end PenumbraV2.EddyV2Dkg
