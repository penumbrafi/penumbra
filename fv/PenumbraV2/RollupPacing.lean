namespace PenumbraV2.RollupPacing

/-- Pure, deterministic L1 settlement pacing policy mirroring `SettlementPolicy` in
    `crates/pq/consensus-simplex/src/syndicate_rollup.rs`. -/
inductive SettlementPolicy where
  | everyBlock
  | everyNBlocks (interval : Nat)
  | onActivity (minIntervalBlocks maxIdleBlocks : Nat)
  deriving DecidableEq, Repr

/-- Deterministic decision returned by `evaluateSettlementPolicy`, mirroring
    `SettlementDecision` in `crates/pq/consensus-simplex/src/syndicate_rollup.rs`. -/
inductive SettlementDecision where
  | skipNoActivity
  | skipIntervalWait
  | skipFeeDeferred
  | settleActivity
  | settleHeartbeat
  deriving DecidableEq, Repr

/-- Evaluate whether a Syndicate Rollup should settle at `l1Height` under `policy`.
    Includes `daBytes` and `daKibPriceUm` (minimum 1 KiB) matching Rust
    `debit_submit_block_fee` (`FeeMarket2dState::base_fee_um`) and
    `rollup-sdk/src/pacer.rs` (`estimate_submit_block_fee_um`).
    `Nat` subtraction is saturating, matching Rust `u64::saturating_sub`, and `Nat`
    multiplication models overflow-free `u128` fee amortization. -/
def estimatedSubmitBlockFeeUm (proveSlotPriceUm daBytes daKibPriceUm : Nat) : Nat :=
  let daKib := max 1 ((daBytes + 1023) / 1024)
  proveSlotPriceUm + daKib * daKibPriceUm

def evaluateSettlementPolicy
    (policy : SettlementPolicy)
    (l1Height lastSettledL1Height pendingL2Txs currentProveSlotPriceUm daBytes daKibPriceUm maxFeePerL2TxUm : Nat) :
    SettlementDecision :=
  let elapsed := l1Height - lastSettledL1Height
  let estimatedFeeUm := estimatedSubmitBlockFeeUm currentProveSlotPriceUm daBytes daKibPriceUm
  match policy with
  | .everyBlock =>
      if pendingL2Txs > 0 then .settleActivity else .settleHeartbeat
  | .everyNBlocks interval =>
      if interval == 0 || elapsed >= interval then
        if pendingL2Txs > 0 then .settleActivity else .settleHeartbeat
      else
        .skipIntervalWait
  | .onActivity minIntervalBlocks maxIdleBlocks =>
      if pendingL2Txs == 0 then
        .skipNoActivity
      else if elapsed >= maxIdleBlocks then
        .settleHeartbeat
      else if elapsed < minIntervalBlocks then
        .skipIntervalWait
      else if maxFeePerL2TxUm > 0 && estimatedFeeUm > maxFeePerL2TxUm * pendingL2Txs then
        .skipFeeDeferred
      else
        .settleActivity

/-- `onActivity` never emits empty L1 settlement blocks when no L2 transactions are pending. -/
theorem on_activity_no_empty_blocks
    (minInterval maxIdle l1Height lastSettled pending slotPrice daBytes daKibPrice maxFee : Nat)
    (hPending : pending = 0) :
    evaluateSettlementPolicy (.onActivity minInterval maxIdle)
      l1Height lastSettled pending slotPrice daBytes daKibPrice maxFee = .skipNoActivity := by
  subst hPending
  unfold evaluateSettlementPolicy
  simp

/-- `onActivity` guarantees bounded latency: once `l1Height - lastSettled ≥ maxIdle` with pending
    activity, fee deferral is overridden and a heartbeat settlement is emitted. -/
theorem on_activity_bounded_latency
    (minInterval maxIdle l1Height lastSettled pending slotPrice daBytes daKibPrice maxFee : Nat)
    (hPending : pending > 0)
    (hIdle : l1Height - lastSettled ≥ maxIdle) :
    evaluateSettlementPolicy (.onActivity minInterval maxIdle)
      l1Height lastSettled pending slotPrice daBytes daKibPrice maxFee = .settleHeartbeat := by
  unfold evaluateSettlementPolicy
  have hNe : (pending == 0) = false := by
    cases pending with
    | zero => omega
    | succ _ => rfl
  simp only [hNe, Bool.false_eq_true, ↓reduceIte, hIdle]

/-- `onActivity` can only defer settlement for fees while strictly below `maxIdle` elapsed blocks. -/
theorem on_activity_fee_defer_only_below_idle
    (minInterval maxIdle l1Height lastSettled pending slotPrice daBytes daKibPrice maxFee : Nat)
    (hDefer : evaluateSettlementPolicy (.onActivity minInterval maxIdle)
      l1Height lastSettled pending slotPrice daBytes daKibPrice maxFee = .skipFeeDeferred) :
    l1Height - lastSettled < maxIdle := by
  unfold evaluateSettlementPolicy at hDefer
  dsimp only at hDefer
  split at hDefer
  · cases hDefer
  · split at hDefer
    · cases hDefer
    · omega

/-- Estimated submit fee always includes at least 1 KiB of DA pricing. -/
theorem estimated_submit_fee_includes_min_one_kib
    (proveSlotPriceUm daBytes daKibPriceUm : Nat) :
    estimatedSubmitBlockFeeUm proveSlotPriceUm daBytes daKibPriceUm ≥
      proveSlotPriceUm + daKibPriceUm := by
  unfold estimatedSubmitBlockFeeUm
  dsimp only
  have h1 : 1 ≤ max 1 ((daBytes + 1023) / 1024) := Nat.le_max_left 1 _
  have hmul : daKibPriceUm ≤ max 1 ((daBytes + 1023) / 1024) * daKibPriceUm :=
    Nat.le_mul_of_pos_left daKibPriceUm h1
  exact Nat.add_le_add_left hmul proveSlotPriceUm

end PenumbraV2.RollupPacing
