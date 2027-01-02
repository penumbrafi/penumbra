import PenumbraV2.KmsCustody

namespace PenumbraV2.EthArbBridge

open PenumbraV2.KmsCustody (countTrue custody_quorum_intersection)

/-- Ethereum Beacon Sync Committee size and period length (`ssz.rs`). -/
def SYNC_COMMITTEE_SIZE : Nat := 512
def SLOTS_PER_PERIOD : Nat := 8192

/-- **Theorem (`eth_sync_committee_quorum_exact`):**
    The `>= 2/3` supermajority guard in `bls.rs:30` matches `votes >= 342` exactly. -/
theorem eth_sync_committee_quorum_exact (votes : Nat) :
    3 * votes ≥ 2 * SYNC_COMMITTEE_SIZE ↔ votes ≥ 342 := by
  unfold SYNC_COMMITTEE_SIZE
  omega

/-- **Capstone Theorem (`eth_sync_committee_overlap_172`):**
    Any two `>= 342/512` Ethereum sync committee subsets overlap in at least `172`
    validators (strictly more than `512 / 3`). -/
theorem eth_sync_committee_overlap_172 {q1 q2 : Fin 512 → Bool}
    (h1 : countTrue q1 ≥ 342) (h2 : countTrue q2 ≥ 342) :
    countTrue (fun i => q1 i && q2 i) ≥ 172 := by
  have hi := custody_quorum_intersection h1 h2
  omega

/-- Abstract Ethereum light client period-tracking state (`crates/util/ibc-client-eth/src/verify.rs`,
    which carries an explicit `frozen : Bool` field). For `consensus-simplex/src/eth_light_client.rs`
    (which has NO `frozen` field), see `BeaconSyncState` and `beacon_sync_step_preserves_inv` below. -/
structure EthPeriodState where
  finalizedSlot : Nat
  currentPeriod : Nat
  nextPeriod : Option Nat
  frozen : Bool

/-- Concrete Beacon Sync state strictly scoped to `crates/pq/consensus-simplex/src/eth_light_client.rs`
    (no `frozen` field; strictly monotonic finalized slot and monotonic budget epoch).
    Note: `l2_light_client.rs`'s `BaseLightClient::record_header` and `ArbLightClient::record_header`
    intentionally cache verified out-of-order historical L2 headers while only advancing
    `finalized_block_number` when `hdr.l2_block_number > self.finalized_block_number`. -/
structure BeaconSyncState where
  finalizedSlot : Nat
  currentPeriod : Nat
  hasNextCommittee : Bool
  budgetEpoch : Nat
  epochSpent : Nat

def BeaconSyncInv (s : BeaconSyncState) : Prop :=
  s.currentPeriod = s.finalizedSlot / SLOTS_PER_PERIOD

inductive BeaconSyncStep : BeaconSyncState → BeaconSyncState → Prop where
  | advanceSlot (s : BeaconSyncState) (newSlot : Nat)
      (hadv : newSlot > s.finalizedSlot)
      (hsamePeriod : newSlot / SLOTS_PER_PERIOD = s.currentPeriod) :
      BeaconSyncStep s { s with
        finalizedSlot := newSlot
        currentPeriod := newSlot / SLOTS_PER_PERIOD }
  | installNextCommittee (s : BeaconSyncState) (finSlot attSlot sigSlot : Nat)
      (hnoNext : s.hasNextCommittee = false)
      (hperiod : attSlot / SLOTS_PER_PERIOD = s.currentPeriod ∧
                 sigSlot / SLOTS_PER_PERIOD = s.currentPeriod)
      (hle : finSlot ≤ s.finalizedSlot) :
      BeaconSyncStep s { s with hasNextCommittee := true }
  | rotatePeriod (s : BeaconSyncState) (newSlot : Nat) (nextHasCommittee : Bool)
      (hadv : newSlot > s.finalizedSlot)
      (hnextPeriod : newSlot / SLOTS_PER_PERIOD = s.currentPeriod + 1)
      (hhasNext : s.hasNextCommittee = true) :
      BeaconSyncStep s { s with
        finalizedSlot := newSlot
        currentPeriod := newSlot / SLOTS_PER_PERIOD
        hasNextCommittee := nextHasCommittee }

theorem beacon_sync_step_preserves_inv {s s' : BeaconSyncState}
    (hinv : BeaconSyncInv s) (hstep : BeaconSyncStep s s') :
    BeaconSyncInv s' ∧ s.finalizedSlot ≤ s'.finalizedSlot ∧ s'.budgetEpoch = s.budgetEpoch := by
  cases hstep with
  | advanceSlot newSlot hadv _ =>
    exact ⟨rfl, Nat.le_of_lt hadv, rfl⟩
  | installNextCommittee _ _ _ _ _ _ =>
    exact ⟨hinv, Nat.le_refl _, rfl⟩
  | rotatePeriod _ _ hadv _ _ =>
    exact ⟨rfl, Nat.le_of_lt hadv, rfl⟩

/-- Installing `next_sync_committee` with `fin_slot ≤ finalized_slot` in the current period
    records `hasNextCommittee = true` without regressing `finalizedSlot` or `currentPeriod`. -/
theorem beacon_sync_install_next_preserves_slot_and_committee
    (s : BeaconSyncState) (finSlot attSlot sigSlot : Nat)
    (hinv : BeaconSyncInv s)
    (hnoNext : s.hasNextCommittee = false)
    (hperiod : attSlot / SLOTS_PER_PERIOD = s.currentPeriod ∧
               sigSlot / SLOTS_PER_PERIOD = s.currentPeriod)
    (hle : finSlot ≤ s.finalizedSlot) :
    let s' : BeaconSyncState := { s with hasNextCommittee := true }
    BeaconSyncStep s s' ∧ BeaconSyncInv s' ∧ s'.finalizedSlot = s.finalizedSlot ∧
    s'.hasNextCommittee = true := by
  exact ⟨BeaconSyncStep.installNextCommittee s finSlot attSlot sigSlot hnoNext hperiod hle,
         hinv, rfl, rfl⟩

/-- Rotating across a period boundary strictly requires `hasNextCommittee = true`:
    advancing `currentPeriod` while `hasNextCommittee = false` is impossible. -/
theorem beacon_sync_rotate_requires_next_committee {s s' : BeaconSyncState}
    (hstep : BeaconSyncStep s s')
    (hrot : s'.currentPeriod = s.currentPeriod + 1)
    (hnoNext : s.hasNextCommittee = false) :
    False := by
  cases hstep with
  | advanceSlot _ _ hsamePeriod =>
    dsimp only at hrot
    rw [hsamePeriod] at hrot
    omega
  | installNextCommittee _ _ _ _ _ _ =>
    dsimp only at hrot
    omega
  | rotatePeriod _ _ _ _ hhasNext =>
    exact absurd (hnoNext.symm.trans hhasNext) (by decide)

/-- Monotonic budget epoch guard matching `eth_light_client.rs` / `l2_light_client.rs`. -/
def beaconRollEpoch (s : BeaconSyncState) (epoch : Nat) : BeaconSyncState :=
  if epoch > s.budgetEpoch then { s with budgetEpoch := epoch, epochSpent := 0 } else s

theorem beacon_sync_stale_budget_epoch_noop (s : BeaconSyncState) (epoch : Nat)
    (hle : epoch ≤ s.budgetEpoch) :
    beaconRollEpoch s epoch = s := by
  unfold beaconRollEpoch
  simp [Nat.not_lt.mpr hle]

/-- Period consistency invariant:
    `currentPeriod = finalizedSlot / 8192` and any queued `nextPeriod` equals `currentPeriod + 1`. -/
def EthPeriodInv (s : EthPeriodState) : Prop :=
  s.currentPeriod = s.finalizedSlot / SLOTS_PER_PERIOD ∧
  (∀ p, s.nextPeriod = some p → p = s.currentPeriod + 1)

/-- Buggy rotation rule that rotates on `signaturePeriod == currentPeriod + 1` instead of
    `finalizedPeriod == currentPeriod + 1` (the real bug we caught during FV audit!). -/
def buggyApply (s : EthPeriodState) (finalizedSlot signatureSlot : Nat) : EthPeriodState :=
  let sigPeriod := signatureSlot / SLOTS_PER_PERIOD
  let rotated := if sigPeriod == s.currentPeriod + 1 then s.currentPeriod + 1 else s.currentPeriod
  { finalizedSlot := finalizedSlot,
    currentPeriod := rotated,
    nextPeriod := s.nextPeriod,
    frozen := false }

/-- **Counterexample Theorem (`eth_buggy_sig_rotation_breaks_inv`):**
    At the exact period boundary `finalizedSlot = 8191` (period 0), `signatureSlot = 8193` (period 1),
    rotating on `signaturePeriod` breaks `EthPeriodInv` (`currentPeriod = 1 ≠ 8191 / 8192 = 0`). -/
theorem eth_buggy_sig_rotation_breaks_inv :
    let s0 : EthPeriodState := { finalizedSlot := 8100, currentPeriod := 0, nextPeriod := some 1, frozen := false }
    EthPeriodInv s0 ∧ ¬ EthPeriodInv (buggyApply s0 8191 8193) := by
  refine ⟨?_, ?_⟩
  · unfold EthPeriodInv SLOTS_PER_PERIOD
    refine ⟨by decide, ?_⟩
    intro p hp
    cases hp
    rfl
  · intro hinv
    have h := hinv.1
    simp [buggyApply, SLOTS_PER_PERIOD] at h

/-- Fixed `apply_update` transition matching `crates/util/ibc-client-eth/src/verify.rs`:
    rotates `currentPeriod` iff `finalizedPeriod == currentPeriod + 1`, and records
    `nextSyncCommittee` (at `attestedPeriod + 1`) iff `attestedPeriod == finalizedPeriod`. -/
inductive EthStep : EthPeriodState → EthPeriodState → Prop where
  | applyUpdate (s : EthPeriodState) (newFinSlot attestedSlot : Nat)
      (hasNext : Bool)
      (hnotFrozen : s.frozen = false)
      (hadv : newFinSlot > s.finalizedSlot)
      (hperiod : newFinSlot / SLOTS_PER_PERIOD = s.currentPeriod ∨
                 newFinSlot / SLOTS_PER_PERIOD = s.currentPeriod + 1)
      (hqueued : newFinSlot / SLOTS_PER_PERIOD = s.currentPeriod + 1 →
                 s.nextPeriod = some (s.currentPeriod + 1)) :
      EthStep s { finalizedSlot := newFinSlot,
                  currentPeriod := newFinSlot / SLOTS_PER_PERIOD,
                  nextPeriod :=
                    let finP := newFinSlot / SLOTS_PER_PERIOD
                    let attP := attestedSlot / SLOTS_PER_PERIOD
                    if finP == s.currentPeriod + 1 then
                      if hasNext && attP == finP then some (finP + 1) else none
                    else
                      if hasNext && attP == finP then some (finP + 1) else s.nextPeriod,
                  frozen := false }
  | freeze (s : EthPeriodState) :
      EthStep s { s with frozen := true }

/-- **Capstone Theorem (`eth_fixed_apply_preserves_inv`):**
    The hardened `apply_update` ALWAYS preserves `EthPeriodInv`, including across exact
    period-boundary updates where `finalizedSlot = 8191`, `attestedSlot = 8192`, `signatureSlot = 8193`. -/
theorem eth_fixed_apply_preserves_inv {s s' : EthPeriodState}
    (hinv : EthPeriodInv s) (hstep : EthStep s s') :
    EthPeriodInv s' ∧ s'.finalizedSlot ≥ s.finalizedSlot := by
  obtain ⟨hcur, hnext⟩ := hinv
  cases hstep with
  | applyUpdate newFinSlot attestedSlot hasNext _ hadv hperiod _ =>
    refine ⟨⟨rfl, ?_⟩, Nat.le_of_lt hadv⟩
    intro p hp
    dsimp only at hp
    split at hp
    · split at hp
      · cases hp; rfl
      · cases hp
    · split at hp
      · cases hp; rfl
      · have hp' := hnext p hp
        rcases hperiod with hsame | hcross
        · rw [hsame]; exact hp'
        · have : (newFinSlot / SLOTS_PER_PERIOD == s.currentPeriod + 1) = true := by
            simp [hcross]
          contradiction
  | freeze =>
    exact ⟨⟨hcur, hnext⟩, Nat.le_refl _⟩

/-- **Theorem (`eth_frozen_is_absorbing`):**
    Once frozen by equivocating finalized roots, `EthPeriodState` cannot unfreeze or advance. -/
theorem eth_frozen_is_absorbing {s s' : EthPeriodState}
    (hfrozen : s.frozen = true) (hstep : EthStep s s') :
    s'.frozen = true ∧ s'.finalizedSlot = s.finalizedSlot := by
  cases hstep with
  | applyUpdate _ _ _ hnf => exact absurd (hfrozen.symm.trans hnf) (by decide)
  | freeze => exact ⟨rfl, rfl⟩

/-- Recursive SSZ Merkle branch fold matching `ssz.rs::verify_merkle_branch`. -/
def foldSszBranch (pairHash : Nat → Nat → Nat) (leaf : Nat) : Nat → List Nat → Nat
  | _, [] => leaf
  | idx, sib :: rest =>
      let parent := if idx % 2 == 1 then pairHash sib leaf else pairHash leaf sib
      foldSszBranch pairHash parent (idx / 2) rest

/-- **Theorem (`ssz_branch_unique_leaf`):**
    Under injective `SHA256` pair compression, if two leaves verify against the exact same
    `(branch, index, root)`, they are strictly equal (`leaf1 = leaf2`). -/
theorem ssz_branch_unique_leaf {pairHash : Nat → Nat → Nat}
    (hinj : ∀ a1 b1 a2 b2, pairHash a1 b1 = pairHash a2 b2 → a1 = a2 ∧ b1 = b2)
    (branch : List Nat) (idx root leaf1 leaf2 : Nat)
    (h1 : foldSszBranch pairHash leaf1 idx branch = root)
    (h2 : foldSszBranch pairHash leaf2 idx branch = root) :
    leaf1 = leaf2 := by
  induction branch generalizing idx leaf1 leaf2 with
  | nil =>
    simp [foldSszBranch] at h1 h2
    exact h1.trans h2.symm
  | cons sib rest ih =>
    simp only [foldSszBranch] at h1 h2
    have hp := ih (idx / 2) _ _ h1 h2
    split at hp
    · exact (hinj sib leaf1 sib leaf2 hp).2
    · exact (hinj leaf1 sib leaf2 sib hp).1

/-- **Capstone Theorem (`arbitrum_two_hop_binding`):**
    Under injective L1 `RollupCore` hash anchoring, canonical L2 header hashing (`keccak256`),
    and L2 Vault MPT lookup, a fixed finalized Ethereum L1 `stateRoot` uniquely binds the
    verified Arbitrum One L2 vault storage value (`v1 = v2`). -/
theorem arbitrum_two_hop_binding
    {rollupConfirmedHash : Nat → Nat → Nat}
    {keccak256 : Nat → Nat}
    {headerStateRoot : Nat → Nat}
    {mptValue : Nat → Nat → Nat}
    (hkeccak_inj : ∀ a b, keccak256 a = keccak256 b → a = b)
    {l1StateRoot assertionKey hdrRlp1 hdrRlp2 slot v1 v2 : Nat}
    (h1 : rollupConfirmedHash l1StateRoot assertionKey = keccak256 hdrRlp1)
    (h2 : rollupConfirmedHash l1StateRoot assertionKey = keccak256 hdrRlp2)
    (hv1 : mptValue (headerStateRoot hdrRlp1) slot = v1)
    (hv2 : mptValue (headerStateRoot hdrRlp2) slot = v2) :
    v1 = v2 := by
  have hhdr : hdrRlp1 = hdrRlp2 := hkeccak_inj hdrRlp1 hdrRlp2 (h1.symm.trans h2)
  rw [hhdr] at hv1
  exact hv1.symm.trans hv2

end PenumbraV2.EthArbBridge
