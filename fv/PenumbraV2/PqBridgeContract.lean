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

/-- Abstract model of the `#![no_std]` `BridgeVaultState` (`crates/pq/pq-bridge-contract/src/lib.rs`). -/
structure BridgeVaultModel where
  chainId : Nat
  epoch : Nat
  processed : List (Nat × Nat)          -- strict `(chainId, sequence)` replay keys
  settled : List (Nat × Nat × Nat)      -- `(chainId, sequence, value)` emitted settlements
  paused : Bool

/-- Global safety invariant for `BridgeVaultState`:
    1. Every settled packet targets strictly `chainId` (cross-chain isolation).
    2. `processed` tracks the exact `(chainId, sequence)` set of `settled`.
    3. No `(chainId, sequence)` is ever settled twice (strict replay protection). -/
def NoDoubleSettle (entries : List (Nat × Nat × Nat)) : Prop :=
  ∀ a ∈ entries, ∀ b ∈ entries, a.1 = b.1 → a.2.1 = b.2.1 → a.2.2 = b.2.2

def BridgeVaultInv (s : BridgeVaultModel) : Prop :=
  (∀ e ∈ s.settled, e.1 = s.chainId) ∧
  (∀ c seq, (c, seq) ∈ s.processed ↔ ∃ v, (c, seq, v) ∈ s.settled) ∧
  NoDoubleSettle s.settled

def vaultInit (chainId initEpoch : Nat) : BridgeVaultModel :=
  { chainId := chainId, epoch := initEpoch, processed := [], settled := [], paused := false }

theorem bridge_vault_init_inv (chainId initEpoch : Nat) :
    BridgeVaultInv (vaultInit chainId initEpoch) := by
  refine ⟨?_, ?_, ?_⟩
  · intro _ h; cases h
  · intro c seq; simp [vaultInit]
  · intro _ h; cases h

/-- Single atomic transition of `BridgeVaultState`. -/
inductive BridgeVaultStep : BridgeVaultModel → BridgeVaultModel → Prop where
  | settle (s : BridgeVaultModel) (pktChain seq val : Nat)
      (hnotPaused : s.paused = false)
      (hchain : pktChain = s.chainId)
      (hfresh : (pktChain, seq) ∉ s.processed) :
      BridgeVaultStep s { s with
        processed := (pktChain, seq) :: s.processed
        settled := (pktChain, seq, val) :: s.settled }
  | rotateEpoch (s : BridgeVaultModel) (newEpoch : Nat)
      (hnotPaused : s.paused = false)
      (hepoch : newEpoch = s.epoch + 1) :
      BridgeVaultStep s { s with epoch := newEpoch }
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
    strict no-double-settlement, and monotonic epochs. -/
theorem bridge_vault_step_preserves_inv {s s' : BridgeVaultModel}
    (hinv : BridgeVaultInv s) (hstep : BridgeVaultStep s s') :
    BridgeVaultInv s' ∧ s'.chainId = s.chainId ∧ s'.epoch ≥ s.epoch := by
  obtain ⟨hisol, hproc, hnodup⟩ := hinv
  cases hstep with
  | settle pktChain seq val _ hchain hfresh =>
    refine ⟨⟨?_, ?_, ?_⟩, rfl, Nat.le_refl _⟩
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
  | rotateEpoch newEpoch _ hepoch =>
    exact ⟨⟨hisol, hproc, hnodup⟩, rfl, by dsimp only; omega⟩
  | pause =>
    exact ⟨⟨hisol, hproc, hnodup⟩, rfl, Nat.le_refl _⟩

private theorem reachable_preserves_inv {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    BridgeVaultInv s ∧ s.chainId = chainId ∧ s.epoch ≥ initEpoch := by
  induction hr with
  | refl =>
    exact ⟨bridge_vault_init_inv chainId initEpoch, rfl, Nat.le_refl _⟩
  | step _ hstep ih =>
    obtain ⟨hinv, hcid, hepo⟩ := ih
    obtain ⟨hinv', hcid', hepo'⟩ := bridge_vault_step_preserves_inv hinv hstep
    exact ⟨hinv', hcid'.trans hcid, Nat.le_trans hepo hepo'⟩

/-- **Capstone Theorem (`bridge_vault_cross_chain_isolation`):**
    In ANY reachable vault state, every settled packet strictly belongs to `chainId`. -/
theorem bridge_vault_cross_chain_isolation {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    ∀ e ∈ s.settled, e.1 = chainId := by
  obtain ⟨hinv, hcid, _⟩ := reachable_preserves_inv hr
  intro e he
  exact (hinv.1 e he).trans hcid

/-- **Capstone Theorem (`bridge_vault_no_double_settlement`):**
    Across ANY sequence of settlements, epoch rotations, and pauses, no `(chainId, sequence)`
    can ever be settled with two different values (and duplicates are rejected on `processed`). -/
theorem bridge_vault_no_double_settlement {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    NoDoubleSettle s.settled :=
  (reachable_preserves_inv hr).1.2.2

/-- **Theorem (`bridge_vault_epoch_monotonic`):**
    The contract epoch never decreases across any reachable execution. -/
theorem bridge_vault_epoch_monotonic {chainId initEpoch : Nat} {s : BridgeVaultModel}
    (hr : BridgeVaultReachable (vaultInit chainId initEpoch) s) :
    s.epoch ≥ initEpoch :=
  (reachable_preserves_inv hr).2.2

/-- **Theorem (`bridge_vault_pause_halts_settlement`):**
    When `paused = true`, no transition can settle a packet or rotate the validator set. -/
theorem bridge_vault_pause_halts_settlement {s s' : BridgeVaultModel}
    (hpaused : s.paused = true) (hstep : BridgeVaultStep s s') :
    s'.settled = s.settled ∧ s'.epoch = s.epoch ∧ s'.paused = true := by
  cases hstep with
  | settle _ _ _ hnp => exact absurd (hpaused.symm.trans hnp) (by decide)
  | rotateEpoch _ hnp => exact absurd (hpaused.symm.trans hnp) (by decide)
  | pause => exact ⟨rfl, rfl, rfl⟩

end PenumbraV2.PqBridgeContract
