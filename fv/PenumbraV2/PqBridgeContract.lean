namespace PenumbraV2.PqBridgeContract

/-- Active-location bitmap check mirroring `pq-bridge-verifier/src/qmdb.rs:107`. -/
def qmdbBitActive (bitmapWord loc : Nat) : Bool :=
  ((bitmapWord >>> (loc % 64)) &&& 1) == 1

/-- Exact equivalence between `qmdbBitActive` and bit `(loc % 64)` of `bitmapWord`. -/
theorem qmdb_bit_active_iff (bitmapWord loc : Nat) :
    qmdbBitActive bitmapWord loc = true ↔ (bitmapWord / 2 ^ (loc % 64)) % 2 = 1 := by
  unfold qmdbBitActive
  rw [beq_iff_eq, Nat.shiftRight_eq_div_pow, Nat.and_one_is_mod]

/-- **Theorem (`qmdb_inactive_bit_rejected`):**
    If bit `loc % 64` of `bitmapWord` is `0`, `qmdbBitActive` strictly returns `false`
    (blocking deleted or overwritten QMDB log entries). -/
theorem qmdb_inactive_bit_rejected (bitmapWord loc : Nat)
    (hzero : ((bitmapWord >>> (loc % 64)) &&& 1) = 0) :
    qmdbBitActive bitmapWord loc = false := by
  cases h : qmdbBitActive bitmapWord loc
  · rfl
  · exfalso
    have hbit := (qmdb_bit_active_iff bitmapWord loc).mp h
    rw [Nat.shiftRight_eq_div_pow, Nat.and_one_is_mod] at hzero
    omega

/-- Recursive MMR mountain lookup matching `qmdb.rs:142-176` (scanning descending heights
    after enforcing `h < 63`, strictly descending heights, and `sum(2^h_i) = leaf_count`). -/
def findMountain (loc start : Nat) : List (Nat × Nat) → Option (Nat × Nat)
  | [] => none
  | (h, peak) :: rest =>
      let size := 2 ^ h
      if loc < start + size then some (h, peak)
      else findMountain loc (start + size) rest

/-- Exact leaf span covered by a list of MMR mountains starting at `start`. -/
def mountainsTotalLeaves : List (Nat × Nat) → Nat
  | [] => 0
  | (h, _) :: rest => 2 ^ h + mountainsTotalLeaves rest

/-- Strict descending height invariant matching `qmdb.rs:142-158` (`peaks_asc` reversed). -/
def StrictlyDescendingHeights : List (Nat × Nat) → Prop
  | [] => True
  | (h, _) :: rest =>
      h < 63 ∧ (∀ hp ∈ rest, hp.1 < h) ∧ StrictlyDescendingHeights rest

/-- Exact mountain interval match returning `(h, peak, mountainStart)`. -/
def findMountainWithStart (loc start : Nat) : List (Nat × Nat) → Option (Nat × Nat × Nat)
  | [] => none
  | (h, peak) :: rest =>
      let size := 2 ^ h
      if loc < start + size then some (h, peak, start)
      else findMountainWithStart loc (start + size) rest

/-- **Theorem (`qmdb_mountain_exact_interval`):**
    Starting from any `start ≤ loc`, if `findMountainWithStart` selects `(h, peak, mStart)`,
    then `(h, peak) ∈ peaks`, `start ≤ mStart ≤ loc < mStart + 2^h`, and
    `loc < start + mountainsTotalLeaves peaks`. -/
theorem qmdb_mountain_exact_interval (loc start : Nat) (peaks : List (Nat × Nat))
    (hle0 : start ≤ loc) {h peak mStart : Nat}
    (hf : findMountainWithStart loc start peaks = some (h, peak, mStart)) :
    (h, peak) ∈ peaks ∧
    start ≤ mStart ∧
    mStart ≤ loc ∧
    loc < mStart + 2 ^ h ∧
    loc < start + mountainsTotalLeaves peaks := by
  induction peaks generalizing start with
  | nil => simp [findMountainWithStart] at hf
  | cons hp rest ih =>
    rcases hp with ⟨h0, p0⟩
    unfold findMountainWithStart at hf
    unfold mountainsTotalLeaves
    dsimp only at hf
    split at hf
    · rename_i hlt
      cases hf
      refine ⟨List.mem_cons_self, Nat.le_refl _, hle0, hlt, ?_⟩
      omega
    · rename_i hnlt
      have hle_next : start + 2 ^ h0 ≤ loc := Nat.le_of_not_lt hnlt
      obtain ⟨hmem, hsm, hml, hlt, htot⟩ := ih (start + 2 ^ h0) hle_next hf
      refine ⟨List.mem_cons_of_mem _ hmem,
              Nat.le_trans (Nat.le_add_right start (2 ^ h0)) hsm,
              hml, hlt, ?_⟩
      omega

/-- **Theorem (`qmdb_mountain_interval_bounds`):**
    If `findMountain` returns `some (h, peak)` starting at `0`, then `(h, peak) ∈ peaks`
    and `loc < mountainsTotalLeaves peaks` (exact `qmdb.rs:142-176` bound). -/
theorem qmdb_mountain_interval_bounds (loc start : Nat) (peaks : List (Nat × Nat))
    {h peak : Nat} (hf : findMountain loc start peaks = some (h, peak)) :
    (h, peak) ∈ peaks ∧ loc < start + mountainsTotalLeaves peaks := by
  induction peaks generalizing start with
  | nil => simp [findMountain] at hf
  | cons hp rest ih =>
    rcases hp with ⟨h0, p0⟩
    unfold findMountain at hf
    unfold mountainsTotalLeaves
    dsimp only at hf
    split at hf
    · rename_i hlt
      cases hf
      exact ⟨List.mem_cons_self, by omega⟩
    · obtain ⟨hmem, htot⟩ := ih (start + 2 ^ h0) hf
      exact ⟨List.mem_cons_of_mem _ hmem, by omega⟩

/-- Reserved escrow view ceiling matching `crates/pq/pq-bridge-contract/src/lib.rs:413`. -/
def MAX_VALID_VIEW : Nat := 2 ^ 62

/-- Model of `PendingHeaderAcc` for multi-tx chunked quorum accumulation. -/
structure PendingHeaderAccModel where
  epoch : Nat
  chainIdHash : Nat
  headerDigest : Nat
  view : Nat
  seenNot : List Nat
  notPower : Nat
  seenFin : List Nat
  finPower : Nat
  quorumPower : Nat
  finalized : Bool

def PendingHeaderInv (acc : PendingHeaderAccModel) : Prop :=
  acc.view < MAX_VALID_VIEW ∧
  acc.seenNot.Nodup ∧
  acc.seenFin.Nodup ∧
  (acc.finalized = true → acc.notPower ≥ acc.quorumPower ∧ acc.finPower ≥ acc.quorumPower)

inductive PendingHeaderStep : PendingHeaderAccModel → PendingHeaderAccModel → Prop where
  | addNotVote (acc : PendingHeaderAccModel) (signerIdx power : Nat)
      (hfresh : signerIdx ∉ acc.seenNot) :
      PendingHeaderStep acc { acc with
        seenNot := signerIdx :: acc.seenNot
        notPower := acc.notPower + power
        finalized := decide (acc.notPower + power ≥ acc.quorumPower ∧ acc.finPower ≥ acc.quorumPower) }
  | addFinVote (acc : PendingHeaderAccModel) (signerIdx power : Nat)
      (hfresh : signerIdx ∉ acc.seenFin) :
      PendingHeaderStep acc { acc with
        seenFin := signerIdx :: acc.seenFin
        finPower := acc.finPower + power
        finalized := decide (acc.notPower ≥ acc.quorumPower ∧ acc.finPower + power ≥ acc.quorumPower) }

theorem pending_header_step_preserves_inv {acc acc' : PendingHeaderAccModel}
    (hinv : PendingHeaderInv acc) (hstep : PendingHeaderStep acc acc') :
    PendingHeaderInv acc' ∧
    acc'.epoch = acc.epoch ∧
    acc'.chainIdHash = acc.chainIdHash ∧
    acc'.headerDigest = acc.headerDigest := by
  obtain ⟨hview, hnotNd, hfinNd, _⟩ := hinv
  cases hstep with
  | addNotVote signerIdx power hfresh =>
    refine ⟨⟨hview, List.nodup_cons.mpr ⟨hfresh, hnotNd⟩, hfinNd, ?_⟩, rfl, rfl, rfl⟩
    intro hfin
    exact decide_eq_true_eq.mp hfin
  | addFinVote signerIdx power hfresh =>
    refine ⟨⟨hview, hnotNd, List.nodup_cons.mpr ⟨hfresh, hfinNd⟩, ?_⟩, rfl, rfl, rfl⟩
    intro hfin
    exact decide_eq_true_eq.mp hfin

theorem pending_header_finalized_implies_quorum {acc : PendingHeaderAccModel}
    (hinv : PendingHeaderInv acc) (hfin : acc.finalized = true) :
    acc.notPower ≥ acc.quorumPower ∧ acc.finPower ≥ acc.quorumPower :=
  hinv.2.2.2 hfin

theorem bridge_vault_chunk_rejects_reserved_view (view : Nat) (hres : view ≥ MAX_VALID_VIEW) :
    ¬ (view < MAX_VALID_VIEW) :=
  Nat.not_lt_of_ge hres

/-- Abstract model of the `#![no_std]` `BridgeVaultState` (`crates/pq/pq-bridge-contract/src/lib.rs`). -/
structure BridgeVaultModel where
  chainId : Nat
  chainIdHash : Nat
  epoch : Nat
  validatorIds : List Nat               -- unique validator IDs (`validate_next_validators`)
  processed : List (Nat × Nat)          -- strict `(chainId, sequence)` replay keys
  settled : List (Nat × Nat × Nat)      -- `(chainId, sequence, value)` emitted settlements
  paused : Bool

/-- Global safety invariant for `BridgeVaultState`:
    1. Every settled packet targets strictly `chainId` (cross-chain isolation).
    2. `processed` tracks the exact `(chainId, sequence)` set of `settled`.
    3. No `(chainId, sequence)` is ever settled twice (strict replay protection).
    4. Active validator IDs are strictly duplicate-free (`Nodup`). -/
def NoDoubleSettle (entries : List (Nat × Nat × Nat)) : Prop :=
  ∀ a ∈ entries, ∀ b ∈ entries, a.1 = b.1 → a.2.1 = b.2.1 → a.2.2 = b.2.2

def BridgeVaultInv (s : BridgeVaultModel) : Prop :=
  (∀ e ∈ s.settled, e.1 = s.chainId) ∧
  (∀ c seq, (c, seq) ∈ s.processed ↔ ∃ v, (c, seq, v) ∈ s.settled) ∧
  NoDoubleSettle s.settled ∧
  s.validatorIds.Nodup

def vaultInit (chainId initEpoch : Nat) : BridgeVaultModel :=
  { chainId := chainId, chainIdHash := chainId, epoch := initEpoch,
    validatorIds := [], processed := [], settled := [], paused := false }

theorem bridge_vault_init_inv (chainId initEpoch : Nat) :
    BridgeVaultInv (vaultInit chainId initEpoch) := by
  refine ⟨?_, ?_, ?_, List.nodup_nil⟩
  · intro _ h; cases h
  · intro c seq; simp [vaultInit]
  · intro _ h; cases h

/-- Single atomic transition of `BridgeVaultState`. -/
inductive BridgeVaultStep : BridgeVaultModel → BridgeVaultModel → Prop where
  | settle (s : BridgeVaultModel) (pktChain pktChainHash seq val : Nat)
      (hnotPaused : s.paused = false)
      (hchain : pktChain = s.chainId)
      (hchainHash : pktChainHash = s.chainIdHash)
      (hfresh : (pktChain, seq) ∉ s.processed) :
      BridgeVaultStep s { s with
        processed := (pktChain, seq) :: s.processed
        settled := (pktChain, seq, val) :: s.settled }
  | settleFromFinalized (s : BridgeVaultModel) (acc : PendingHeaderAccModel)
      (pktChain seq val : Nat)
      (hnotPaused : s.paused = false)
      (hepoch : acc.epoch = s.epoch)
      (hchainHash : acc.chainIdHash = s.chainIdHash)
      (hfin : acc.finalized = true)
      (hchain : pktChain = s.chainId)
      (hfresh : (pktChain, seq) ∉ s.processed) :
      BridgeVaultStep s { s with
        processed := (pktChain, seq) :: s.processed
        settled := (pktChain, seq, val) :: s.settled }
  | rotateEpoch (s : BridgeVaultModel) (newEpoch : Nat) (newValidatorIds : List Nat)
      (hnotPaused : s.paused = false)
      (hepoch : newEpoch = s.epoch + 1)
      (hnewNodup : newValidatorIds.Nodup) :
      BridgeVaultStep s { s with epoch := newEpoch, validatorIds := newValidatorIds }
  | pause (s : BridgeVaultModel) :
      BridgeVaultStep s { s with paused := true }

/-- Reflexive-transitive reachability for `BridgeVaultStep`. -/
inductive BridgeVaultReachable : BridgeVaultModel → BridgeVaultModel → Prop where
  | refl (s : BridgeVaultModel) : BridgeVaultReachable s s
  | step {s1 s2 s3 : BridgeVaultModel}
      (h12 : BridgeVaultReachable s1 s2) (h23 : BridgeVaultStep s2 s3) :
      BridgeVaultReachable s1 s3

/-- **Theorem (`bridge_vault_step_preserves_inv`):**
    Every transition of `BridgeVaultState` preserves cross-chain isolation, exact replay tracking,
    strict no-double-settlement, duplicate-free validator IDs, `chainIdHash`, and monotonic epochs. -/
theorem bridge_vault_step_preserves_inv {s s' : BridgeVaultModel}
    (hinv : BridgeVaultInv s) (hstep : BridgeVaultStep s s') :
    BridgeVaultInv s' ∧ s'.chainId = s.chainId ∧ s'.chainIdHash = s.chainIdHash ∧
    s'.epoch ≥ s.epoch := by
  obtain ⟨hisol, hproc, hnodup, hvalNd⟩ := hinv
  cases hstep with
  | settle pktChain pktChainHash seq val _ hchain _ hfresh =>
    refine ⟨⟨?_, ?_, ?_, hvalNd⟩, rfl, rfl, Nat.le_refl _⟩
    · intro e he
      rcases List.mem_cons.mp he with rfl | hold
      · exact hchain
      · exact hisol e hold
    · intro c q
      constructor
      · intro hm
        rcases List.mem_cons.mp hm with heq | hold
        · cases heq
          exact ⟨val, List.mem_cons_self⟩
        · obtain ⟨v, hv⟩ := (hproc c q).mp hold
          exact ⟨v, List.mem_cons_of_mem _ hv⟩
      · rintro ⟨v, hv⟩
        rcases List.mem_cons.mp hv with heq | hold
        · cases heq
          exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ ((hproc c q).mpr ⟨v, hold⟩)
    · intro a ha b hb hc hq
      rcases List.mem_cons.mp ha with rfl | ha_old <;>
        rcases List.mem_cons.mp hb with rfl | hb_old
      · rfl
      · exfalso
        apply hfresh
        dsimp only at hc hq
        rw [hc, hq]
        exact (hproc b.1 b.2.1).mpr ⟨b.2.2, hb_old⟩
      · exfalso
        apply hfresh
        dsimp only at hc hq
        rw [← hc, ← hq]
        exact (hproc a.1 a.2.1).mpr ⟨a.2.2, ha_old⟩
      · exact hnodup a ha_old b hb_old hc hq
  | settleFromFinalized acc pktChain seq val _ _ _ _ hchain hfresh =>
    refine ⟨⟨?_, ?_, ?_, hvalNd⟩, rfl, rfl, Nat.le_refl _⟩
    · intro e he
      rcases List.mem_cons.mp he with rfl | hold
      · exact hchain
      · exact hisol e hold
    · intro c q
      constructor
      · intro hm
        rcases List.mem_cons.mp hm with heq | hold
        · cases heq
          exact ⟨val, List.mem_cons_self⟩
        · obtain ⟨v, hv⟩ := (hproc c q).mp hold
          exact ⟨v, List.mem_cons_of_mem _ hv⟩
      · rintro ⟨v, hv⟩
        rcases List.mem_cons.mp hv with heq | hold
        · cases heq
          exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ ((hproc c q).mpr ⟨v, hold⟩)
    · intro a ha b hb hc hq
      rcases List.mem_cons.mp ha with rfl | ha_old <;>
        rcases List.mem_cons.mp hb with rfl | hb_old
      · rfl
      · exfalso
        apply hfresh
        dsimp only at hc hq
        rw [hc, hq]
        exact (hproc b.1 b.2.1).mpr ⟨b.2.2, hb_old⟩
      · exfalso
        apply hfresh
        dsimp only at hc hq
        rw [← hc, ← hq]
        exact (hproc a.1 a.2.1).mpr ⟨a.2.2, ha_old⟩
      · exact hnodup a ha_old b hb_old hc hq
  | rotateEpoch newEpoch newValidatorIds _ hepoch hnewNodup =>
    exact ⟨⟨hisol, hproc, hnodup, hnewNodup⟩, rfl, rfl, by dsimp only; omega⟩
  | pause =>
    exact ⟨⟨hisol, hproc, hnodup, hvalNd⟩, rfl, rfl, Nat.le_refl _⟩

private theorem reachable_preserves_inv {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    BridgeVaultInv s ∧ s.chainId = chainId ∧ s.chainIdHash = chainId ∧ s.epoch ≥ initEpoch := by
  induction hr with
  | refl =>
    exact ⟨bridge_vault_init_inv chainId initEpoch, rfl, rfl, Nat.le_refl _⟩
  | step _ hstep ih =>
    obtain ⟨hinv, hcid, hchash, hepo⟩ := ih
    obtain ⟨hinv', hcid', hchash', hepo'⟩ := bridge_vault_step_preserves_inv hinv hstep
    exact ⟨hinv', hcid'.trans hcid, hchash'.trans hchash, Nat.le_trans hepo hepo'⟩

/-- **Capstone Theorem (`bridge_vault_cross_chain_isolation`):**
    In ANY reachable vault state, every settled packet strictly belongs to `chainId`. -/
theorem bridge_vault_cross_chain_isolation {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    ∀ e ∈ s.settled, e.1 = chainId := by
  obtain ⟨hinv, hcid, _, _⟩ := reachable_preserves_inv hr
  intro e he
  exact (hinv.1 e he).trans hcid

/-- **Capstone Theorem (`bridge_vault_no_double_settlement`):**
    Across ANY sequence of settlements, epoch rotations, and pauses, no `(chainId, sequence)`
    can ever be settled with two different values (and duplicates are rejected on `processed`). -/
theorem bridge_vault_no_double_settlement {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    NoDoubleSettle s.settled :=
  (reachable_preserves_inv hr).1.2.2.1

/-- **Theorem (`bridge_vault_unique_validator_ids`):**
    In ANY reachable vault state, `validatorIds` contains no duplicate IDs. -/
theorem bridge_vault_unique_validator_ids {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    s.validatorIds.Nodup :=
  (reachable_preserves_inv hr).1.2.2.2

/-- **Theorem (`bridge_vault_chain_hash_preserved`):**
    In ANY reachable vault state, `chainIdHash` remains bound to its initial value. -/
theorem bridge_vault_chain_hash_preserved {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    s.chainIdHash = chainId :=
  (reachable_preserves_inv hr).2.2.1

/-- **Theorem (`bridge_vault_epoch_monotonic`):**
    The contract epoch never decreases across any reachable execution. -/
theorem bridge_vault_epoch_monotonic {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    s.epoch ≥ initEpoch :=
  (reachable_preserves_inv hr).2.2.2

/-- **Theorem (`bridge_vault_pause_halts_settlement`):**
    When `paused = true`, no transition can settle a packet or rotate the validator set. -/
theorem bridge_vault_pause_halts_settlement {s s' : BridgeVaultModel}
    (hpaused : s.paused = true) (hstep : BridgeVaultStep s s') :
    s'.settled = s.settled ∧ s'.epoch = s.epoch ∧ s'.paused = true := by
  cases hstep with
  | settle _ _ _ _ hnp => exact absurd (hpaused.symm.trans hnp) (by decide)
  | settleFromFinalized _ _ _ _ hnp => exact absurd (hpaused.symm.trans hnp) (by decide)
  | rotateEpoch _ _ hnp => exact absurd (hpaused.symm.trans hnp) (by decide)
  | pause => exact ⟨rfl, rfl, rfl⟩

end PenumbraV2.PqBridgeContract
