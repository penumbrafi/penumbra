namespace PenumbraV2

/-- Reserved consensus-only migration channel (`PQ_MIGRATION_CHANNEL = u64::MAX`). -/
def PQ_MIGRATION_CHANNEL : Nat := 18446744073709551615

/-- Transaction origin/kind entering `PqShieldedPool`. -/
inductive TxKind
  | publicTransfer
  | publicIbcWithdrawal (channel : Nat)
  | publicPoolMigrateIn
  | publicFrostBridgeMint
  | publicIbcV1Mint
  | publicIbcV2EvmMint
  | consensusLegacyMigrateMint (amount : Nat)
  | consensusExternalBridgeMint (amount : Nat)
  deriving DecidableEq

/-- Public `POST /submit_tx` origin classifier. -/
def isPublicSubmit : TxKind → Bool
  | .consensusLegacyMigrateMint _ => false
  | .consensusExternalBridgeMint _ => false
  | _ => true

/-- Formal model of `TxApplyPolicy::mainnet()` admission guard. -/
def mainnetPolicyAllows : TxKind → Bool
  | .publicTransfer => true
  | .publicIbcWithdrawal ch => ch != PQ_MIGRATION_CHANNEL
  | .publicPoolMigrateIn => false
  | .publicFrostBridgeMint => false
  | .publicIbcV1Mint => false
  | .publicIbcV2EvmMint => false
  | .consensusLegacyMigrateMint _ => true
  | .consensusExternalBridgeMint _ => true

/-- **No Public Mint Forgery (`mainnet_policy_blocks_public_mint`):**
    Under `TxApplyPolicy::mainnet()`, no public `submit_tx` call can execute any privileged mint
    action or target `PQ_MIGRATION_CHANNEL`. -/
theorem mainnet_policy_blocks_public_mint (tx : TxKind) (hpub : isPublicSubmit tx = true)
    (hallow : mainnetPolicyAllows tx = true) :
    tx = .publicTransfer ∨ ∃ ch, tx = .publicIbcWithdrawal ch ∧ ch ≠ PQ_MIGRATION_CHANNEL := by
  cases tx with
  | publicTransfer => left; rfl
  | publicIbcWithdrawal ch =>
    right
    refine ⟨ch, rfl, ?_⟩
    simp [mainnetPolicyAllows] at hallow
    exact hallow
  | publicPoolMigrateIn => simp [mainnetPolicyAllows] at hallow
  | publicFrostBridgeMint => simp [mainnetPolicyAllows] at hallow
  | publicIbcV1Mint => simp [mainnetPolicyAllows] at hallow
  | publicIbcV2EvmMint => simp [mainnetPolicyAllows] at hallow
  | consensusLegacyMigrateMint _ => simp [isPublicSubmit] at hpub
  | consensusExternalBridgeMint _ => simp [isPublicSubmit] at hpub

/-- Abstract asset bucket distinguishing native `upenumbra` returns from wrapped foreign assets. -/
inductive InteropAssetKind
  | nativeUm
  | wrappedForeign
  deriving DecidableEq

/-- Abstract state of the `InteropTurnstile` pre-pool admission manhole mirroring
    `crates/pq/consensus-simplex/src/interop_turnstile.rs` (`exported_um_by_chain`,
    per-bucket circuit breaker, and rolling epoch velocity cap). -/
structure InteropTurnstileState where
  claimedNullifiers : List Nat
  bridgePaused : Bool
  bucketBreakerTripped : Bool
  bridgeSupplyCap : Nat
  bridgedSupply : Nat
  exportedUmByChain : Nat
  nativeUmTotalReturned : Nat
  epochWindowId : Nat
  epochMinted : Nat
  maxEpochMint : Nat

/-- Transition validity invariant for `InteropTurnstile`:
    wrapped foreign supply stays within `bridgeSupplyCap`, and rolling per-epoch minting stays
    within `maxEpochMint`. Native `upenumbra` returns are bounded by `exportedUmByChain` and
    `maxEpochMint` rather than a lifetime `bridgeSupplyCap`. -/
def InteropTurnstileState.inv (t : InteropTurnstileState) : Prop :=
  t.bridgedSupply ≤ t.bridgeSupplyCap ∧
  t.epochMinted ≤ t.maxEpochMint

/-- Pre-pool `InteropTurnstile` admission step:
    - `admitBridgeMint` (wrapped foreign assets): enforces pause, breaker, nullifier uniqueness,
      `0 < amt`, `bridgedSupply + amt ≤ bridgeSupplyCap`, and rolling epoch velocity cap.
    - `recordOutboundExport`: records real outbound native `upenumbra` into `exportedUmByChain`.
    - `admitNativeUmReturn`: enforces pause, breaker, nullifier uniqueness, `0 < amt`,
      `amt ≤ exportedUmByChain`, and rolling epoch velocity cap WITHOUT incrementing `bridgedSupply`
      (matching P4-R4-03).
    - `pause` / `tripBreaker`: halt further mints/returns. -/
inductive TurnstileStep : InteropTurnstileState → InteropTurnstileState → Nat → Nat → Prop
  | admitBridgeMint (t : InteropTurnstileState) (nf amt epoch : Nat)
      (hnotPaused : t.bridgePaused = false)
      (hnotTripped : t.bucketBreakerTripped = false)
      (hfresh : nf ∉ t.claimedNullifiers)
      (hpos : 0 < amt)
      (hcap : t.bridgedSupply + amt ≤ t.bridgeSupplyCap)
      (hepochGe : epoch ≥ t.epochWindowId)
      (hvel : (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt ≤ t.maxEpochMint) :
      TurnstileStep t { t with
        claimedNullifiers := nf :: t.claimedNullifiers
        bridgedSupply := t.bridgedSupply + amt
        epochWindowId := if epoch > t.epochWindowId then epoch else t.epochWindowId
        epochMinted := (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt } nf amt
  | recordOutboundExport (t : InteropTurnstileState) (nf amt : Nat)
      (hnotPaused : t.bridgePaused = false)
      (hpos : 0 < amt) :
      TurnstileStep t { t with exportedUmByChain := t.exportedUmByChain + amt } nf amt
  | admitNativeUmReturn (t : InteropTurnstileState) (nf amt epoch : Nat)
      (hnotPaused : t.bridgePaused = false)
      (hnotTripped : t.bucketBreakerTripped = false)
      (hfresh : nf ∉ t.claimedNullifiers)
      (hpos : 0 < amt)
      (hbacked : amt ≤ t.exportedUmByChain)
      (hepochGe : epoch ≥ t.epochWindowId)
      (hvel : (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt ≤ t.maxEpochMint) :
      TurnstileStep t { t with
        claimedNullifiers := nf :: t.claimedNullifiers
        exportedUmByChain := t.exportedUmByChain - amt
        nativeUmTotalReturned := t.nativeUmTotalReturned + amt
        epochWindowId := if epoch > t.epochWindowId then epoch else t.epochWindowId
        epochMinted := (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt } nf amt
  | pause (t : InteropTurnstileState) (nf amt : Nat) :
      TurnstileStep t { t with bridgePaused := true } nf amt
  | tripBreaker (t : InteropTurnstileState) (nf amt : Nat) :
      TurnstileStep t { t with bucketBreakerTripped := true } nf amt

/-- Every `TurnstileStep` preserves `InteropTurnstileState.inv`. -/
theorem turnstile_step_preserves_inv {t t' : InteropTurnstileState} {nf amt : Nat}
    (hinv : t.inv) (hstep : TurnstileStep t t' nf amt) : t'.inv := by
  obtain ⟨hbc, hvel_old⟩ := hinv
  cases hstep with
  | admitBridgeMint _ _ _ _ _ _ _ hcap _ hvel => exact ⟨hcap, hvel⟩
  | recordOutboundExport _ _ _ _ => exact ⟨hbc, hvel_old⟩
  | admitNativeUmReturn _ _ _ _ _ _ _ _ _ hvel => exact ⟨hbc, hvel⟩
  | pause _ _ => exact ⟨hbc, hvel_old⟩
  | tripBreaker _ _ => exact ⟨hbc, hvel_old⟩

/-- Native `upenumbra` returns conserve backing (`exportedUmByChain` decreases by exact `amt`)
    and never pollute the wrapped foreign `bridgedSupply` bucket. -/
theorem turnstile_native_um_return_bounded_by_export
    (t : InteropTurnstileState) (nf amt epoch : Nat)
    (hnotPaused : t.bridgePaused = false)
    (hnotTripped : t.bucketBreakerTripped = false)
    (hfresh : nf ∉ t.claimedNullifiers)
    (hpos : 0 < amt)
    (hbacked : amt ≤ t.exportedUmByChain)
    (hepochGe : epoch ≥ t.epochWindowId)
    (hvel : (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt ≤ t.maxEpochMint) :
    let t' : InteropTurnstileState := { t with
      claimedNullifiers := nf :: t.claimedNullifiers
      exportedUmByChain := t.exportedUmByChain - amt
      nativeUmTotalReturned := t.nativeUmTotalReturned + amt
      epochWindowId := if epoch > t.epochWindowId then epoch else t.epochWindowId
      epochMinted := (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt }
    TurnstileStep t t' nf amt ∧
    amt ≤ t.exportedUmByChain ∧
    t'.exportedUmByChain + amt = t.exportedUmByChain ∧
    t'.bridgedSupply = t.bridgedSupply := by
  refine ⟨TurnstileStep.admitNativeUmReturn t nf amt epoch hnotPaused hnotTripped hfresh hpos
            hbacked hepochGe hvel, hbacked, ?_, rfl⟩
  dsimp only
  omega

/-- Even when cumulative `nativeUmTotalReturned` already equals or exceeds `bridgeSupplyCap`,
    a backed native `upenumbra` return within the epoch velocity cap is still admitted. -/
theorem turnstile_native_um_return_allows_exceeding_supply_cap
    (t : InteropTurnstileState) (nf amt epoch : Nat)
    (hnotPaused : t.bridgePaused = false)
    (hnotTripped : t.bucketBreakerTripped = false)
    (hfresh : nf ∉ t.claimedNullifiers)
    (hpos : 0 < amt)
    (hbacked : amt ≤ t.exportedUmByChain)
    (hrollover : epoch > t.epochWindowId)
    (hvelAmt : amt ≤ t.maxEpochMint)
    (hoverCap : t.nativeUmTotalReturned + amt > t.bridgeSupplyCap) :
    let t' : InteropTurnstileState := { t with
      claimedNullifiers := nf :: t.claimedNullifiers
      exportedUmByChain := t.exportedUmByChain - amt
      nativeUmTotalReturned := t.nativeUmTotalReturned + amt
      epochWindowId := epoch
      epochMinted := amt }
    TurnstileStep t t' nf amt ∧
    t'.nativeUmTotalReturned > t'.bridgeSupplyCap ∧
    t'.bridgedSupply = t.bridgedSupply := by
  have hvel : (if epoch > t.epochWindowId then 0 else t.epochMinted) + amt ≤ t.maxEpochMint := by
    simp [hrollover, hvelAmt]
  have hstep : TurnstileStep t { t with
      claimedNullifiers := nf :: t.claimedNullifiers
      exportedUmByChain := t.exportedUmByChain - amt
      nativeUmTotalReturned := t.nativeUmTotalReturned + amt
      epochWindowId := epoch
      epochMinted := amt } nf amt := by
    simpa [hrollover] using
      TurnstileStep.admitNativeUmReturn t nf amt epoch hnotPaused hnotTripped hfresh hpos
        hbacked (Nat.le_of_lt hrollover) hvel
  exact ⟨hstep, hoverCap, rfl⟩

/-- Outbound export strictly increases `exportedUmByChain` without altering `bridgedSupply`. -/
theorem turnstile_export_increases_backing
    (t : InteropTurnstileState) (nf amt : Nat)
    (hnotPaused : t.bridgePaused = false) (hpos : 0 < amt) :
    let t' : InteropTurnstileState := { t with exportedUmByChain := t.exportedUmByChain + amt }
    TurnstileStep t t' nf amt ∧
    t'.exportedUmByChain = t.exportedUmByChain + amt ∧
    t'.bridgedSupply = t.bridgedSupply :=
  ⟨TurnstileStep.recordOutboundExport t nf amt hnotPaused hpos, rfl, rfl⟩

/-- When a bucket circuit breaker is tripped, no admission or return can proceed. -/
theorem turnstile_breaker_blocks_mints {t t' : InteropTurnstileState} {nf amt : Nat}
    (htripped : t.bucketBreakerTripped = true)
    (hstep : TurnstileStep t t' nf amt) :
    t'.claimedNullifiers = t.claimedNullifiers ∧
    t'.bridgedSupply = t.bridgedSupply ∧
    t'.nativeUmTotalReturned = t.nativeUmTotalReturned := by
  cases hstep with
  | admitBridgeMint _ _ _ _ hnt => exact absurd (htripped.symm.trans hnt) (by decide)
  | recordOutboundExport => exact ⟨rfl, rfl, rfl⟩
  | admitNativeUmReturn _ _ _ _ hnt => exact absurd (htripped.symm.trans hnt) (by decide)
  | pause => exact ⟨rfl, rfl, rfl⟩
  | tripBreaker => exact ⟨rfl, rfl, rfl⟩

/-- Abstract shielded pool state tracking nullifiers, turnstile caps, freeze flag, and supplies.
    At runtime the bridge admission boundary is split across two layers:
    1. `InteropTurnstile` (`TurnstileStep`) guards `bridgePaused`, `bridgeSupplyCap`, `amt > 0`,
       and turnstile nullifier uniqueness;
    2. `PqShieldedPool` (`PoolStep`) independently enforces replay uniqueness and `amt > 0`
       on `FrostBridgeMint` / `IbcV2EvmMint`. -/
structure PoolState where
  spentNullifiers : List Nat
  legacyCumInflow : Nat
  legacyEpochInflow : Nat
  turnstileCap : Nat
  epochCap : Nat
  legacyV1Frozen : Bool
  bridgePaused : Bool
  bridgeSupplyCap : Nat
  nativeUmSupply : Nat
  bridgedSupply : Nat

/-- Transition validity invariant: every accepted bridge/spend step checks nullifier freshness,
    turnstile cap, epoch velocity breaker, bridge supply cap, and `legacy_v1_frozen`. -/
def PoolState.inv (s : PoolState) : Prop :=
  s.legacyCumInflow ≤ s.turnstileCap ∧
  s.legacyEpochInflow ≤ s.epochCap ∧
  s.bridgedSupply ≤ s.bridgeSupplyCap

/-- Single state transition step for `PqShieldedPool` (defense-in-depth layer).
    For `externalBridgeMint`, the pool independently enforces replay uniqueness (`hfresh`) and
    strict positivity (`hpos`); pause and supply-cap checks are enforced at `InteropTurnstile`. -/
inductive PoolStep : PoolState → PoolState → Prop
  | spend (s : PoolState) (nf : Nat)
      (hfresh : nf ∉ s.spentNullifiers) :
      PoolStep s { s with spentNullifiers := nf :: s.spentNullifiers }
  | legacyMigrate (s : PoolState) (amt : Nat)
      (hnotFrozen : s.legacyV1Frozen = false)
      (hcap : s.legacyCumInflow + amt ≤ s.turnstileCap)
      (hepoch : s.legacyEpochInflow + amt ≤ s.epochCap) :
      PoolStep s { s with
        legacyCumInflow := s.legacyCumInflow + amt
        legacyEpochInflow := s.legacyEpochInflow + amt }
  | externalBridgeMint (s : PoolState) (nf amt : Nat)
      (hnotPaused : s.bridgePaused = false)
      (hfresh : nf ∉ s.spentNullifiers)
      (hpos : 0 < amt)
      (hcap : s.bridgedSupply + amt ≤ s.bridgeSupplyCap) :
      PoolStep s { s with
        spentNullifiers := nf :: s.spentNullifiers
        bridgedSupply := s.bridgedSupply + amt }
  | epochRollover (s : PoolState) :
      PoolStep s { s with legacyEpochInflow := 0 }
  | freezeLegacy (s : PoolState) :
      PoolStep s { s with legacyV1Frozen := true }
  | pauseBridge (s : PoolState) :
      PoolStep s { s with bridgePaused := true }

/-- Combined two-layer (`InteropTurnstile` + `PqShieldedPool`) state. -/
structure TwoLayerState where
  turnstile : InteropTurnstileState
  pool : PoolState

/-- Synchronized two-layer invariant: turnstile and pool agree on bridge pause, supply cap,
    and bridged supply, and both satisfy their layer invariants. -/
def TwoLayerState.inv (st : TwoLayerState) : Prop :=
  st.turnstile.inv ∧
  st.pool.inv ∧
  st.turnstile.bridgePaused = st.pool.bridgePaused ∧
  st.turnstile.bridgeSupplyCap = st.pool.bridgeSupplyCap ∧
  st.turnstile.bridgedSupply = st.pool.bridgedSupply

/-- Accepted two-layer bridge mint: first admitted by `InteropTurnstile`, then applied by
    `PqShieldedPool` (each independently rejecting `amt = 0` and duplicate nullifiers). -/
inductive TwoLayerBridgeMint : TwoLayerState → TwoLayerState → Nat → Nat → Prop
  | mint (st : TwoLayerState) (t' : InteropTurnstileState) (nf amt epoch : Nat)
      (ht : TurnstileStep st.turnstile t' nf amt)
      (htNotPaused : st.turnstile.bridgePaused = false)
      (htNotTripped : st.turnstile.bucketBreakerTripped = false)
      (htPos : 0 < amt)
      (htCap : st.turnstile.bridgedSupply + amt ≤ st.turnstile.bridgeSupplyCap)
      (htEpochGe : epoch ≥ st.turnstile.epochWindowId)
      (htVel : (if epoch > st.turnstile.epochWindowId then 0 else st.turnstile.epochMinted) + amt
               ≤ st.turnstile.maxEpochMint)
      (hpFresh : nf ∉ st.pool.spentNullifiers)
      (hpPos : 0 < amt)
      (htEq : t' = { st.turnstile with
        claimedNullifiers := nf :: st.turnstile.claimedNullifiers
        bridgedSupply := st.turnstile.bridgedSupply + amt
        epochWindowId := if epoch > st.turnstile.epochWindowId then epoch else st.turnstile.epochWindowId
        epochMinted := (if epoch > st.turnstile.epochWindowId then 0 else st.turnstile.epochMinted) + amt }) :
      TwoLayerBridgeMint st
        { turnstile := t'
          pool := { st.pool with
            spentNullifiers := nf :: st.pool.spentNullifiers
            bridgedSupply := st.pool.bridgedSupply + amt } }
        nf amt

/-- **Two-Layer Bridge Mint Invariant (`two_layer_bridge_mint_preserves_inv`):**
    Every bridge mint crossing `InteropTurnstile` into `PqShieldedPool` preserves both layer
    invariants, enforces `0 < amt`, and keeps bridged supply synchronized. -/
theorem two_layer_bridge_mint_preserves_inv {st st' : TwoLayerState} {nf amt : Nat}
    (hinv : st.inv) (hstep : TwoLayerBridgeMint st st' nf amt) :
    st'.inv ∧ 0 < amt := by
  obtain ⟨_htinv, ⟨hcum, hepoch, _hbc⟩, hpauseEq, hcapEq, hsupEq⟩ := hinv
  cases hstep with
  | mint _ _ _ _ _ _ _ htPos htCap _ htVel _ _ htEq =>
    subst htEq
    refine ⟨⟨⟨htCap, htVel⟩, ⟨hcum, hepoch, ?_⟩, hpauseEq, hcapEq, ?_⟩, htPos⟩
    · rw [← hsupEq, ← hcapEq]; exact htCap
    · simp [hsupEq]

/-- **Zero-Amount Rejection (`two_layer_rejects_zero_bridge_mint`):**
    No `TwoLayerBridgeMint` transition can succeed with `amt = 0`, because both
    `InteropTurnstile` and `PqShieldedPool` enforce strict positivity (`0 < amt`). -/
theorem two_layer_rejects_zero_bridge_mint {st st' : TwoLayerState} {nf : Nat} :
    ¬ TwoLayerBridgeMint st st' nf 0 := by
  intro hstep
  cases hstep with
  | mint _ _ _ _ _ _ _ htPos _ _ _ _ _ _ => exact Nat.lt_irrefl 0 htPos

/-- **Monotonic Nullifier Invariant (`double_spend_impossible`):**
    A previously spent nullifier can never be re-spent in a `spend` or `externalBridgeMint` step. -/
theorem double_spend_impossible {s s' : PoolState} {nf : Nat}
    (hstep : PoolStep s s') (hspent : nf ∈ s.spentNullifiers) :
    nf ∈ s'.spentNullifiers := by
  cases hstep <;> simp [hspent]

/-- **Turnstile Cap & Velocity Breaker Invariant (`turnstile_cap_invariant`):**
    Every accepted pool transition preserves legacy cumulative, per-epoch, and bridge supply caps. -/
theorem turnstile_cap_invariant {s s' : PoolState}
    (hinv : s.inv) (hstep : PoolStep s s') : s'.inv := by
  obtain ⟨hcum, hepoch, hbc⟩ := hinv
  cases hstep with
  | spend => exact ⟨hcum, hepoch, hbc⟩
  | legacyMigrate _ _ hc he => exact ⟨hc, he, hbc⟩
  | externalBridgeMint _ _ _ _ _ hcap => exact ⟨hcum, hepoch, hcap⟩
  | epochRollover => exact ⟨hcum, Nat.zero_le _, hbc⟩
  | freezeLegacy => exact ⟨hcum, hepoch, hbc⟩
  | pauseBridge => exact ⟨hcum, hepoch, hbc⟩

/-- **Legacy Freeze Invariant (`legacy_freeze_stops_inflow`):**
    When `legacy_v1_frozen = true`, no transition can increase `legacyCumInflow`. -/
theorem legacy_freeze_stops_inflow {s s' : PoolState}
    (hfrozen : s.legacyV1Frozen = true) (hstep : PoolStep s s') :
    s'.legacyCumInflow = s.legacyCumInflow := by
  cases hstep with
  | spend => rfl
  | legacyMigrate _ hnf => exact absurd (hfrozen.symm.trans hnf) (by decide)
  | externalBridgeMint => rfl
  | epochRollover => rfl
  | freezeLegacy => rfl
  | pauseBridge => rfl

/-- **Bridge Pause Invariant (`bridge_pause_stops_mint`):**
    When `bridgePaused = true`, no transition can increase `bridgedSupply`. -/
theorem bridge_pause_stops_mint {s s' : PoolState}
    (hpaused : s.bridgePaused = true) (hstep : PoolStep s s') :
    s'.bridgedSupply = s.bridgedSupply := by
  cases hstep with
  | spend => rfl
  | legacyMigrate => rfl
  | externalBridgeMint _ _ hnp => exact absurd (hpaused.symm.trans hnp) (by decide)
  | epochRollover => rfl
  | freezeLegacy => rfl
  | pauseBridge => rfl

/-- **Native `UM` Supply Isolation (`external_bridge_preserves_native_um`):**
    External bridge mints never alter native `UM` supply. -/
theorem external_bridge_preserves_native_um {s : PoolState} (amt : Nat) :
    ({ s with bridgedSupply := s.bridgedSupply + amt }).nativeUmSupply = s.nativeUmSupply := rfl

end PenumbraV2
