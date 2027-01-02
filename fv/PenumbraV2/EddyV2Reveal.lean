/-
  Formal Verification of epoch-gated post-finality `FlowDecryptShare` reveal collector
  (eddy-v2 Task E4, `crates/pq/consensus-simplex/src/eddy_reveal.rs`):
  1. Reveal admission is disabled when `activationEpoch = none` or `s.epoch < ep`.
  2. Wrong-epoch, oversized (`!withinCap`), and invalid-signature shares are rejected
     without modifying collector state.
  3. Duplicate validator indices are rejected without changing `validCount`, and
     admitting a second share with the same validator index immediately after an
     admitted share is rejected with unchanged `validCount`.
  4. `quorumReached` is monotone under share admission.
  5. `validCount` grows by at most 1 per step, and `seenValidators.Nodup` is preserved.

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.EddyV2Reveal

/-- Epoch activation configuration for EddyV2 reveal processing. -/
structure EddyV2EpochConfig where
  activationEpoch : Option Nat
  deriving DecidableEq, Repr

/-- Whether EddyV2 reveal collection is active at `epoch`. -/
def isActiveAtEpoch (cfg : EddyV2EpochConfig) (epoch : Nat) : Bool :=
  match cfg.activationEpoch with
  | none => false
  | some ep => decide (ep ≤ epoch)

/-- Abstract post-finality `FlowDecryptShare` submitted by a validator. -/
structure RevealShare where
  epoch : Nat
  validatorIndex : Nat
  validSig : Bool
  withinCap : Bool
  deriving DecidableEq, Repr

/-- Per-epoch reveal share collector tracking admitted validator indices. -/
structure RevealCollector where
  cfg : EddyV2EpochConfig
  expectedEpoch : Nat
  threshold : Nat
  seenValidators : List Nat
  deriving DecidableEq, Repr

/-- Number of admitted valid reveal shares. -/
def validCount (c : RevealCollector) : Nat :=
  c.seenValidators.length

/-- Whether the collector has admitted at least `threshold` valid shares. -/
def quorumReached (c : RevealCollector) : Bool :=
  decide (c.threshold ≤ validCount c)

/-- Guarded admission of a post-finality reveal share. -/
def admitShare (c : RevealCollector) (s : RevealShare) : Bool × RevealCollector :=
  if isActiveAtEpoch c.cfg s.epoch &&
     (s.epoch == c.expectedEpoch) &&
     s.withinCap &&
     s.validSig &&
     !c.seenValidators.contains s.validatorIndex then
    (true, { c with seenValidators := s.validatorIndex :: c.seenValidators })
  else
    (false, c)

/-- Reveal share admission is disabled before the activation epoch (or when disabled). -/
theorem reveal_disabled_before_activation
    (c : RevealCollector) (s : RevealShare)
    (h : c.cfg.activationEpoch = none ∨ ∃ ep, c.cfg.activationEpoch = some ep ∧ s.epoch < ep) :
    (admitShare c s).1 = false ∧ (admitShare c s).2 = c := by
  have hInactive : isActiveAtEpoch c.cfg s.epoch = false := by
    unfold isActiveAtEpoch
    rcases h with hNone | ⟨ep, hSome, hLt⟩
    · simp [hNone]
    · simp [hSome]
      omega
  simp [admitShare, hInactive]

/-- Shares targeting a different epoch than `expectedEpoch` are rejected unchanged. -/
theorem reveal_wrong_epoch_rejected
    (c : RevealCollector) (s : RevealShare)
    (h : s.epoch ≠ c.expectedEpoch) :
    (admitShare c s).1 = false ∧ (admitShare c s).2 = c := by
  have hNe : (s.epoch == c.expectedEpoch) = false := by
    simp [h]
  simp [admitShare, hNe]

/-- Oversized shares (`withinCap = false`) are rejected unchanged. -/
theorem reveal_oversized_rejected
    (c : RevealCollector) (s : RevealShare)
    (h : s.withinCap = false) :
    (admitShare c s).1 = false ∧ (admitShare c s).2 = c := by
  simp [admitShare, h]

/-- Shares with invalid signatures (`validSig = false`) are rejected unchanged. -/
theorem reveal_invalid_sig_rejected
    (c : RevealCollector) (s : RevealShare)
    (h : s.validSig = false) :
    (admitShare c s).1 = false ∧ (admitShare c s).2 = c := by
  simp [admitShare, h]

/-- If `admitShare` accepts `s`, its validator index is recorded in `seenValidators`. -/
theorem reveal_admit_records_validator
    (c : RevealCollector) (s : RevealShare)
    (h : (admitShare c s).1 = true) :
    s.validatorIndex ∈ (admitShare c s).2.seenValidators := by
  unfold admitShare at h ⊢
  by_cases hCond :
      (isActiveAtEpoch c.cfg s.epoch &&
        (s.epoch == c.expectedEpoch) &&
        s.withinCap &&
        s.validSig &&
        !c.seenValidators.contains s.validatorIndex) = true
  · rw [if_pos hCond]
    exact List.mem_cons_self
  · rw [if_neg hCond] at h
    exact Bool.noConfusion h

/-- A share from an already-seen validator is rejected and leaves `validCount` unchanged. -/
theorem reveal_duplicate_validator_rejected
    (c : RevealCollector) (s : RevealShare)
    (hseen : s.validatorIndex ∈ c.seenValidators) :
    (admitShare c s).1 = false ∧ validCount (admitShare c s).2 = validCount c := by
  simp [admitShare, hseen]

/-- Admitting a share `s2` with the same validator index immediately after an admitted
    share `s1` is rejected and leaves `validCount` unchanged. -/
theorem reveal_duplicate_after_admit_rejected
    (c : RevealCollector) (s1 s2 : RevealShare)
    (h1 : (admitShare c s1).1 = true)
    (hsame : s1.validatorIndex = s2.validatorIndex) :
    (admitShare (admitShare c s1).2 s2).1 = false ∧
    validCount (admitShare (admitShare c s1).2 s2).2 = validCount (admitShare c s1).2 := by
  have hseen : s2.validatorIndex ∈ (admitShare c s1).2.seenValidators := by
    rw [← hsame]
    exact reveal_admit_records_validator c s1 h1
  exact reveal_duplicate_validator_rejected (admitShare c s1).2 s2 hseen

/-- Each admission step never decreases `validCount`. -/
theorem reveal_validCount_mono (c : RevealCollector) (s : RevealShare) :
    validCount c ≤ validCount (admitShare c s).2 := by
  unfold admitShare
  split
  · simp [validCount]
  · simp [validCount]

/-- Each admission step increases `validCount` by at most 1. -/
theorem reveal_admit_count_le_succ (c : RevealCollector) (s : RevealShare) :
    validCount (admitShare c s).2 ≤ validCount c + 1 := by
  unfold admitShare
  split
  · simp [validCount]
  · simp [validCount]

/-- Admission preserves the no-duplicate invariant on `seenValidators`. -/
theorem reveal_admit_preserves_nodup
    (c : RevealCollector) (s : RevealShare)
    (hnodup : c.seenValidators.Nodup) :
    (admitShare c s).2.seenValidators.Nodup := by
  unfold admitShare
  split
  · rename_i hCond
    have hNotMem : s.validatorIndex ∉ c.seenValidators := by
      intro hMem
      simp [hMem] at hCond
    simpa [List.nodup_cons] using ⟨hNotMem, hnodup⟩
  · exact hnodup

/-- Once the reveal quorum threshold is reached, admitting any further share preserves quorum. -/
theorem reveal_quorum_reached_monotone
    (c : RevealCollector) (s : RevealShare)
    (hq : validCount c ≥ c.threshold) :
    validCount (admitShare c s).2 ≥ c.threshold ∧
    quorumReached (admitShare c s).2 = true := by
  have hThr : (admitShare c s).2.threshold = c.threshold := by
    unfold admitShare
    split <;> rfl
  have hMono := reveal_validCount_mono c s
  have hGe : validCount (admitShare c s).2 ≥ c.threshold := Nat.le_trans hq hMono
  refine ⟨hGe, ?_⟩
  simp [quorumReached, hThr, hGe]

end PenumbraV2.EddyV2Reveal
