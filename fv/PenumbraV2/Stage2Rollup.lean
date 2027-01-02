namespace PenumbraV2.Stage2Rollup

/-- Minimum Stage-2 program upgrade exit-window delay (30 days at 2s slots). -/
def stage2ProgramUpgradeDelayBlocks : Nat := 1296000

structure RollupState where
  programId : Nat
  pendingProgramId : Option Nat
  activatesAt : Nat
  feeTank : Nat
  pendingInboxEscrow : Nat
  settledVault : Nat

def applyUpgrade (st : RollupState) (now : Nat) : RollupState :=
  match st.pendingProgramId with
  | some next =>
    if now ≥ st.activatesAt then
      { st with programId := next, pendingProgramId := none, activatesAt := 0 }
    else
      st
  | none => st

def scheduleUpgrade (st : RollupState) (next now delay : Nat) : RollupState :=
  if delay = 0 then
    { st with programId := next, pendingProgramId := none, activatesAt := 0 }
  else
    { st with pendingProgramId := some next, activatesAt := now + delay }

def debitFee (st : RollupState) (fee : Nat) : Option RollupState :=
  if st.feeTank ≥ fee then
    some { st with feeTank := st.feeTank - fee }
  else
    none

/-- Pending upgrades NEVER alter `programId` before `activatesAt`. -/
theorem timelock_blocks_early_activation
    (st : RollupState) (now next : Nat)
    (hp : st.pendingProgramId = some next)
    (hlt : now < st.activatesAt) :
    (applyUpgrade st now).programId = st.programId := by
  unfold applyUpgrade
  rw [hp]
  simp [Nat.not_le.mpr hlt]

/-- Once `now ≥ activatesAt`, pending upgrades activate deterministically to `next`. -/
theorem timelock_activates_at_maturity
    (st : RollupState) (now next : Nat)
    (hp : st.pendingProgramId = some next)
    (hge : now ≥ st.activatesAt) :
    (applyUpgrade st now).programId = next := by
  unfold applyUpgrade
  rw [hp]
  simp [hge]

/-- Scheduling with `delay ≥ stage2ProgramUpgradeDelayBlocks` blocks immediate activation. -/
theorem schedule_stage2_preserves_program_id
    (st : RollupState) (next now delay : Nat)
    (hd : delay ≥ stage2ProgramUpgradeDelayBlocks) :
    let st' := scheduleUpgrade st next now delay
    st'.programId = st.programId ∧
    (∀ t, t < now + delay → (applyUpgrade st' t).programId = st.programId) := by
  have hne : delay ≠ 0 := by unfold stage2ProgramUpgradeDelayBlocks at hd; omega
  dsimp only
  unfold scheduleUpgrade
  simp only [hne, ↓reduceIte]
  refine ⟨trivial, ?_⟩
  intro t ht
  unfold applyUpgrade
  simp [Nat.not_le.mpr ht]

/-- DA fee tank debits never underflow `feeTank`. -/
theorem fee_tank_debit_no_underflow
    (st st' : RollupState) (fee : Nat)
    (h : debitFee st fee = some st') :
    st'.feeTank + fee = st.feeTank := by
  unfold debitFee at h
  split at h
  · cases h
    dsimp only
    omega
  · cases h

/-- `ForceExit` escrow and settled vault ledgers are strictly invariant under DA fee debits. -/
theorem force_exit_escrow_invariant_under_fee_debit
    (st st' : RollupState) (fee : Nat)
    (h : debitFee st fee = some st') :
    st'.pendingInboxEscrow = st.pendingInboxEscrow ∧
    st'.settledVault = st.settledVault := by
  unfold debitFee at h
  split at h
  · cases h
    exact ⟨rfl, rfl⟩
  · cases h

end PenumbraV2.Stage2Rollup
