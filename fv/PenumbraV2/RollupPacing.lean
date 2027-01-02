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
    `Nat` subtraction is saturating, matching Rust `u64::saturating_sub`, and `Nat`
    multiplication models overflow-free `u128` fee amortization. -/
def evaluateSettlementPolicy
    (policy : SettlementPolicy)
    (l1Height lastSettledL1Height pendingL2Txs currentProveSlotPriceUm maxFeePerL2TxUm : Nat) :
    SettlementDecision :=
  let elapsed := l1Height - lastSettledL1Height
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
      else if maxFeePerL2TxUm > 0 && currentProveSlotPriceUm > maxFeePerL2TxUm * pendingL2Txs then
        .skipFeeDeferred
      else
        .settleActivity

/-- `onActivity` never emits empty L1 settlement blocks when no L2 transactions are pending. -/
theorem on_activity_no_empty_blocks
    (minInterval maxIdle l1Height lastSettled pending slotPrice maxFee : Nat)
    (hPending : pending = 0) :
    evaluateSettlementPolicy (.onActivity minInterval maxIdle)
      l1Height lastSettled pending slotPrice maxFee = .skipNoActivity := by
  subst hPending
  unfold evaluateSettlementPolicy
  simp

/-- `onActivity` guarantees bounded latency: once `l1Height - lastSettled ≥ maxIdle` with pending
    activity, fee deferral is overridden and a heartbeat settlement is emitted. -/
theorem on_activity_bounded_latency
    (minInterval maxIdle l1Height lastSettled pending slotPrice maxFee : Nat)
    (hPending : pending > 0)
    (hIdle : l1Height - lastSettled ≥ maxIdle) :
    evaluateSettlementPolicy (.onActivity minInterval maxIdle)
      l1Height lastSettled pending slotPrice maxFee = .settleHeartbeat := by
  unfold evaluateSettlementPolicy
  have hNe : (pending == 0) = false := by
    cases pending with
    | zero => omega
    | succ _ => rfl
  simp only [hNe, Bool.false_eq_true, ↓reduceIte, hIdle]

/-- `onActivity` can only defer settlement for fees while strictly below `maxIdle` elapsed blocks. -/
theorem on_activity_fee_defer_only_below_idle
    (minInterval maxIdle l1Height lastSettled pending slotPrice maxFee : Nat)
    (hDefer : evaluateSettlementPolicy (.onActivity minInterval maxIdle)
      l1Height lastSettled pending slotPrice maxFee = .skipFeeDeferred) :
    l1Height - lastSettled < maxIdle := by
  unfold evaluateSettlementPolicy at hDefer
  dsimp only at hDefer
  split at hDefer
  · cases hDefer
  · split at hDefer
    · cases hDefer
    · omega

end PenumbraV2.RollupPacing
