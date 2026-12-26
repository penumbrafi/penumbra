/-
  Formal Verification of Penumbra v2 Compute PropAMM RouterPool, ZODA Fraud-Slash,
  and Simplex-Slot Proof-of-Throughput (`crates/pq/pq-pool/src/compute.rs`):
  1. `router_pool_deposit_withdraw_conservation`: LP deposit/withdraw preserve exact cash == equity.
  2. `router_pool_route_sla_conservation`: SLA-discounted routing with LP spread preserves
     `poolCash = lpEquity + buyers + providersOwed + auditors`.
  3. `zoda_slash_exact_split_and_bond_bound`: ZODA fraud slash never exceeds `bondUm` and
     splits `slashed = bounty + recovery` identically while preserving pool conservation.
  4. `propamm_quote_monotonic_in_utilization`: effective PropAMM price is monotonically
     non-decreasing in utilization `active ≤ cap`.
  5. `speed_cert_replay_impossibility`: any ZODA trace whose `batchSessionId ≠ promptSeed`
     is unconditionally rejected.
  6. `speed_tier_sound_threshold`: proven throughput tier implies its exact lower bound
     (`turbo ≥ 80`, `fast ≥ 40`, `economy ≥ 15` tok/s).

  Uses zero `sorry`s and zero custom axioms.
-/

namespace PenumbraV2.ComputePropAmm

structure PoolState where
  poolCash : Nat
  lpEquity : Nat
  buyers : Nat
  providersOwed : Nat
  auditors : Nat
  totalShares : Nat
  deriving DecidableEq, Repr

def PoolInv (s : PoolState) : Prop :=
  s.poolCash = s.lpEquity + s.buyers + s.providersOwed + s.auditors

def depositLp (s : PoolState) (amount shares : Nat) : Option PoolState :=
  if 0 < amount && 0 < shares then
    some { s with
      poolCash := s.poolCash + amount
      lpEquity := s.lpEquity + amount
      totalShares := s.totalShares + shares }
  else none

def withdrawLp (s : PoolState) (shares umOut : Nat) : Option PoolState :=
  if 0 < shares && shares ≤ s.totalShares && 0 < umOut && umOut ≤ s.lpEquity && umOut ≤ s.poolCash then
    some { s with
      poolCash := s.poolCash - umOut
      lpEquity := s.lpEquity - umOut
      totalShares := s.totalShares - shares }
  else none

/-- LP deposit and withdrawal preserve exact vault conservation. -/
theorem router_pool_deposit_withdraw_conservation
    {s s' : PoolState} {a sh : Nat}
    (hinv : PoolInv s) :
    (depositLp s a sh = some s' → PoolInv s') ∧
    (withdrawLp s sh a = some s' → PoolInv s') := by
  refine ⟨?_, ?_⟩
  · intro h
    unfold depositLp at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      unfold PoolInv at hinv ⊢
      dsimp only
      omega
    · simp at h
  · intro h
    unfold withdrawLp at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      simp only [Option.some.injEq] at h
      subst h
      unfold PoolInv at hinv ⊢
      dsimp only
      omega
    · simp at h

def routeWithSla (s : PoolState) (grossCost slaDiscount spread : Nat) : Option PoolState :=
  if slaDiscount ≤ grossCost then
    let providerCost := grossCost - slaDiscount
    let buyerTotal := providerCost + spread
    if buyerTotal ≤ s.buyers then
      some { s with
        buyers := s.buyers - buyerTotal
        providersOwed := s.providersOwed + providerCost
        lpEquity := s.lpEquity + spread }
    else none
  else none

/-- SLA-discounted PropAMM routing with LP spread strictly preserves total pool conservation. -/
theorem router_pool_route_sla_conservation
    {s s' : PoolState} {gross disc spread : Nat}
    (hinv : PoolInv s)
    (h : routeWithSla s gross disc spread = some s') :
    PoolInv s' := by
  unfold routeWithSla at h
  split at h
  · dsimp only at h
    split at h
    · rename_i hbuy
      simp only [Option.some.injEq] at h
      subst h
      unfold PoolInv at hinv ⊢
      dsimp only
      omega
    · simp at h
  · simp at h

def applyZodaSlash (s : PoolState) (bondUm slashBps bountyBps : Nat) :
    Option (PoolState × Nat × Nat × Nat) :=
  if 0 < slashBps && slashBps ≤ 10000 && bountyBps ≤ 10000 then
    let slashed := (bondUm * slashBps) / 10000
    let bounty := (slashed * bountyBps) / 10000
    let recovery := slashed - bounty
    let s' := { s with
      poolCash := s.poolCash + slashed
      auditors := s.auditors + bounty
      lpEquity := s.lpEquity + recovery }
    some (s', slashed, bounty, recovery)
  else none

/-- ZODA slash is bounded by `bondUm`, splits exactly `slashed = bounty + recovery`,
    and preserves `PoolInv`. -/
theorem zoda_slash_exact_split_and_bond_bound
    {s s' : PoolState} {bond slashBps bountyBps slashed bounty recovery : Nat}
    (hinv : PoolInv s)
    (h : applyZodaSlash s bond slashBps bountyBps = some (s', slashed, bounty, recovery)) :
    slashed ≤ bond ∧ bounty + recovery = slashed ∧ PoolInv s' := by
  unfold applyZodaSlash at h
  split at h
  · rename_i hc
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    rcases h with ⟨hs, hsl, hb, hr⟩
    subst hs; subst hsl; subst hb; subst hr
    have h1 : bond * slashBps ≤ bond * 10000 := Nat.mul_le_mul_left bond hc.1.2
    have hslashed_le : (bond * slashBps) / 10000 ≤ bond := by
      calc (bond * slashBps) / 10000 ≤ (bond * 10000) / 10000 := Nat.div_le_div_right h1
      _ = bond := Nat.mul_div_cancel bond (by decide)
    have h2 : ((bond * slashBps) / 10000) * bountyBps ≤ ((bond * slashBps) / 10000) * 10000 :=
      Nat.mul_le_mul_left _ hc.2
    have hbounty_le : (((bond * slashBps) / 10000) * bountyBps) / 10000 ≤ (bond * slashBps) / 10000 := by
      calc (((bond * slashBps) / 10000) * bountyBps) / 10000
          ≤ (((bond * slashBps) / 10000) * 10000) / 10000 := Nat.div_le_div_right h2
        _ = (bond * slashBps) / 10000 := Nat.mul_div_cancel _ (by decide)
    refine ⟨hslashed_le, ?_, ?_⟩
    · omega
    · unfold PoolInv at hinv ⊢
      dsimp only
      omega
  · simp at h

def propammUtilBps (active cap : Nat) : Nat :=
  if cap = 0 then 10000 else min 10000 ((active * 10000) / cap)

def propammEffectivePrice (base slopeBps active cap : Nat) : Nat :=
  let u := propammUtilBps active cap
  (base * (10000 + (slopeBps * u) / 10000)) / 10000

/-- PropAMM effective price is monotonically non-decreasing in utilization. -/
theorem propamm_quote_monotonic_in_utilization
    (base slopeBps cap a1 a2 : Nat)
    (hle : a1 ≤ a2) :
    propammEffectivePrice base slopeBps a1 cap ≤ propammEffectivePrice base slopeBps a2 cap := by
  unfold propammEffectivePrice propammUtilBps
  split
  · exact Nat.le_refl _
  · have hdiv : (a1 * 10000) / cap ≤ (a2 * 10000) / cap :=
      Nat.div_le_div_right (Nat.mul_le_mul_right 10000 hle)
    have hmin : min 10000 ((a1 * 10000) / cap) ≤ min 10000 ((a2 * 10000) / cap) := by
      omega
    have hsm : (slopeBps * min 10000 ((a1 * 10000) / cap)) / 10000 ≤
        (slopeBps * min 10000 ((a2 * 10000) / cap)) / 10000 :=
      Nat.div_le_div_right (Nat.mul_le_mul_left slopeBps hmin)
    exact Nat.div_le_div_right (Nat.mul_le_mul_left base (Nat.add_le_add_left hsm 10000))

def checkSpeedReplay (promptSeed batchSessionId : Nat) (zodaPassed : Bool) : Bool :=
  (promptSeed == batchSessionId) && zodaPassed

/-- Replaying a ZODA trace from a different session is unconditionally rejected. -/
theorem speed_cert_replay_impossibility
    {promptSeed batchSessionId : Nat} {zodaPassed : Bool}
    (hne : promptSeed ≠ batchSessionId) :
    checkSpeedReplay promptSeed batchSessionId zodaPassed = false := by
  unfold checkSpeedReplay
  have hbeq : (promptSeed == batchSessionId) = false := beq_false_of_ne hne
  simp [hbeq]

def speedTier (milliTps : Nat) : Nat :=
  if 80000 ≤ milliTps then 3
  else if 40000 ≤ milliTps then 2
  else if 15000 ≤ milliTps then 1
  else 0

/-- Every non-zero `speedTier` badge strictly guarantees its declared throughput floor. -/
theorem speed_tier_sound_threshold (milliTps : Nat) :
    (speedTier milliTps = 3 → 80000 ≤ milliTps) ∧
    (speedTier milliTps = 2 → 40000 ≤ milliTps) ∧
    (speedTier milliTps = 1 → 15000 ≤ milliTps) := by
  unfold speedTier
  refine ⟨?_, ?_, ?_⟩ <;> intro h <;> split at h <;> try omega
  · split at h <;> try omega
    split at h <;> omega
  · split at h <;> try omega
    split at h <;> omega
  · split at h <;> try omega
    split at h <;> omega

-- ============================================================================
-- Security Fix Proofs (Virtual Offset ERC-4626, Auth Gates, Sandwich Guards)
-- ============================================================================

def virtualOffset : Nat := 1000000

def erc4626DepositShares (equity shares amount : Nat) : Nat :=
  (amount * (shares + virtualOffset)) / (equity + virtualOffset)

def erc4626WithdrawAssets (equity shares burn : Nat) : Nat :=
  (burn * (equity + virtualOffset)) / (shares + virtualOffset)

/-- Under ERC-4626 virtual offset `V = 1_000_000`, solvency `S ≤ E` is inductively
    preserved across deposit, slash/recovery inflow, AND withdraw, and every withdrawal
    satisfies `umOut ≤ E` (the vault can never become insolvent). -/
theorem erc4626_virtual_offset_solvency_invariant
    (equity shares a r burn : Nat)
    (hsolv : shares ≤ equity)
    (hburn : burn ≤ shares) :
    let m := erc4626DepositShares equity shares a
    let out := erc4626WithdrawAssets equity shares burn
    shares + m ≤ equity + a ∧
    shares ≤ equity + r ∧
    out ≤ equity ∧
    shares - burn ≤ equity - out := by
  dsimp only [erc4626DepositShares, erc4626WithdrawAssets]
  have hden_e : 0 < equity + virtualOffset := by unfold virtualOffset; omega
  have hden_s : 0 < shares + virtualOffset := by unfold virtualOffset; omega
  -- 1. Deposit: m ≤ a because (shares + V) ≤ (equity + V)
  have hm_le : (a * (shares + virtualOffset)) / (equity + virtualOffset) ≤ a := by
    have hmul : a * (shares + virtualOffset) ≤ a * (equity + virtualOffset) :=
      Nat.mul_le_mul_left a (Nat.add_le_add_right hsolv virtualOffset)
    calc (a * (shares + virtualOffset)) / (equity + virtualOffset)
        ≤ (a * (equity + virtualOffset)) / (equity + virtualOffset) := Nat.div_le_div_right hmul
      _ = a := Nat.mul_div_cancel a hden_e
  -- 2. Withdraw: out ≤ equity because burn * (equity + V) ≤ equity * (shares + V)
  have hout_le : (burn * (equity + virtualOffset)) / (shares + virtualOffset) ≤ equity := by
    have h1 : burn * (equity + virtualOffset) ≤ shares * (equity + virtualOffset) :=
      Nat.mul_le_mul_right _ hburn
    have h2 : shares * (equity + virtualOffset) ≤ equity * (shares + virtualOffset) := by
      have : shares * equity + shares * virtualOffset ≤ equity * shares + equity * virtualOffset := by
        rw [Nat.mul_comm equity shares]
        exact Nat.add_le_add_left (Nat.mul_le_mul_right virtualOffset hsolv) _
      simpa [Nat.mul_add] using this
    calc (burn * (equity + virtualOffset)) / (shares + virtualOffset)
        ≤ (equity * (shares + virtualOffset)) / (shares + virtualOffset) :=
          Nat.div_le_div_right (Nat.le_trans h1 h2)
      _ = equity := Nat.mul_div_cancel equity hden_s
  -- 3. Post-withdraw solvency: shares - burn ≤ equity - out
  have hpost_solv : shares - burn ≤ equity - (burn * (equity + virtualOffset)) / (shares + virtualOffset) := by
    let out := (burn * (equity + virtualOffset)) / (shares + virtualOffset)
    have hdm : out * (shares + virtualOffset) ≤ burn * (equity + virtualOffset) := by
      have := Nat.div_mul_le_self (burn * (equity + virtualOffset)) (shares + virtualOffset)
      exact this
    have hkey : out ≤ burn + (equity - shares) := by
      have hlhs : out * (shares + virtualOffset) ≤ (burn + (equity - shares)) * (shares + virtualOffset) := by
        have hdiff : burn * (equity + virtualOffset) =
            burn * (shares + virtualOffset) + burn * (equity - shares) := by
          have : equity + virtualOffset = (shares + virtualOffset) + (equity - shares) := by omega
          rw [this, Nat.mul_add]
        have hstep : burn * (equity - shares) ≤ (equity - shares) * (shares + virtualOffset) := by
          rw [Nat.mul_comm burn (equity - shares)]
          exact Nat.mul_le_mul_left (equity - shares) (Nat.le_trans hburn (Nat.le_add_right shares virtualOffset))
        rw [Nat.add_mul]
        exact Nat.le_trans hdm (by rw [hdiff]; exact Nat.add_le_add_left hstep _)
      exact Nat.le_of_mul_le_mul_right hlhs hden_s
    omega
  exact ⟨by omega, by omega, hout_le, hpost_solv⟩

/-- Depositing `a` and immediately burning the minted shares yields `≤ a` (zero rounding-drain profit). -/
theorem erc4626_roundtrip_no_profit
    (equity shares a : Nat) :
    let m := erc4626DepositShares equity shares a
    erc4626WithdrawAssets (equity + a) (shares + m) m ≤ a := by
  dsimp only [erc4626DepositShares, erc4626WithdrawAssets]
  let m := (a * (shares + virtualOffset)) / (equity + virtualOffset)
  have hden' : 0 < shares + m + virtualOffset := by
    have hv : 0 < virtualOffset := by decide
    exact Nat.add_pos_right (shares + m) hv
  have hfloor : m * (equity + virtualOffset) ≤ a * (shares + virtualOffset) :=
    Nat.div_mul_le_self (a * (shares + virtualOffset)) (equity + virtualOffset)
  have hmain : m * (equity + a + virtualOffset) ≤ a * (shares + m + virtualOffset) := by
    have hl : m * (equity + a + virtualOffset) = m * (equity + virtualOffset) + m * a := by
      have : equity + a + virtualOffset = (equity + virtualOffset) + a := by omega
      rw [this, Nat.mul_add]
    have hr : a * (shares + m + virtualOffset) = a * (shares + virtualOffset) + m * a := by
      have : shares + m + virtualOffset = (shares + virtualOffset) + m := by omega
      rw [this, Nat.mul_add, Nat.mul_comm a m]
    rw [hl, hr]
    exact Nat.add_le_add_right hfloor (m * a)
  calc (m * (equity + a + virtualOffset)) / (shares + m + virtualOffset)
      ≤ (a * (shares + m + virtualOffset)) / (shares + m + virtualOffset) := Nat.div_le_div_right hmain
    _ = a := Nat.mul_div_cancel a hden'

def checkZodaSlashAuth (authMatch : Bool) (driftPpm maxPpm : Nat) : Option Nat :=
  if authMatch && maxPpm < driftPpm then some driftPpm else none

/-- `ComputeZodaSlash` fails closed without matching consensus audit authorization. -/
theorem zoda_slash_requires_consensus_auth
    (driftPpm maxPpm : Nat) :
    checkZodaSlashAuth false driftPpm maxPpm = none := by
  rfl

def checkSpeedAttestGate
    (height startSlot endSlot lastSlot : Nat)
    (slotHashOk zodaAuthOk seedMatch replayOk : Bool) : Bool :=
  (startSlot < endSlot) && (endSlot ≤ height) && (lastSlot ≤ startSlot) &&
  slotHashOk && zodaAuthOk && seedMatch && replayOk

/-- `ComputeSpeedAttest` rejects future slots, slot regressions, forged block hashes,
    and unaudited ZODA traces unconditionally. -/
theorem speed_attest_requires_auth_and_height_bound
    (height startSlot endSlot lastSlot : Nat)
    (slotHashOk zodaAuthOk seedMatch replayOk : Bool)
    (h : checkSpeedAttestGate height startSlot endSlot lastSlot slotHashOk zodaAuthOk seedMatch replayOk = true) :
    startSlot < endSlot ∧ endSlot ≤ height ∧ lastSlot ≤ startSlot ∧
    slotHashOk = true ∧ zodaAuthOk = true ∧ seedMatch = true ∧ replayOk = true := by
  unfold checkSpeedAttestGate at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩
  exact ⟨h1, h2, h3, h4, h5, h6, h7⟩

def checkSameTxRouterGuard (seenDeposit seenWithdraw seenSlash : Bool) : Bool :=
  !(seenDeposit && (seenWithdraw || seenSlash))

/-- Same-tx deposit+withdraw or deposit+slash sandwiching is unconditionally rejected. -/
theorem same_tx_deposit_slash_or_withdraw_rejected
    (seenWithdraw seenSlash : Bool)
    (h : seenWithdraw = true ∨ seenSlash = true) :
    checkSameTxRouterGuard true seenWithdraw seenSlash = false := by
  unfold checkSameTxRouterGuard
  rcases h with hw | hs
  · rw [hw]; simp
  · rw [hs]; simp

-- ============================================================================
-- Governance Empowerment: Per-Module Flags, Bounded Params & Emergency Pause
-- ============================================================================

structure GovConfig where
  enableStakingGov : Bool
  enableDexAuctions : Bool
  enableEscrow : Bool
  enableLendingMargin : Bool
  enableSyndicates : Bool
  enableComputeRouter : Bool
  bountyBps : Nat
  minBondUm : Nat
  bf16DriftPpm : Nat
  fp8DriftPpm : Nat
  q4DriftPpm : Nat
  deriving DecidableEq, Repr

def GovConfigValid (c : GovConfig) : Bool :=
  (c.bountyBps ≤ 5000) &&
  (100000000 ≤ c.minBondUm) &&
  (1000 ≤ c.bf16DriftPpm && c.bf16DriftPpm ≤ 50000) &&
  (10000 ≤ c.fp8DriftPpm && c.fp8DriftPpm ≤ 150000) &&
  (50000 ≤ c.q4DriftPpm && c.q4DriftPpm ≤ 400000) &&
  (c.bf16DriftPpm < c.fp8DriftPpm && c.fp8DriftPpm < c.q4DriftPpm)

def allowModule (devnetBypass flag : Bool) : Bool :=
  devnetBypass || flag

/-- Mainnet (`devnetBypass = false`) strictly fails closed whenever a module flag is `false`. -/
theorem gov_feature_gate_fail_closed :
    allowModule false false = false := by
  rfl

/-- Enabling one governance module (e.g. `compute_router`) never enables another module (e.g. `escrow`). -/
theorem gov_module_isolation (flagA flagB : Bool)
    (hB : flagB = false) :
    allowModule false flagA = flagA ∧ allowModule false flagB = false := by
  subst hB
  simp [allowModule]

def allowRouterWithdraw (devnetBypass flag : Bool) (totalShares : Nat) : Bool :=
  devnetBypass || flag || (0 < totalShares)

/-- Under an emergency pause (`flag = false`), new deposits are blocked while existing LPs
    (`0 < totalShares`) can always withdraw (un-hostage guarantee). -/
theorem gov_emergency_pause_preserves_lp_exit (totalShares : Nat)
    (hpos : 0 < totalShares) :
    allowModule false false = false ∧ allowRouterWithdraw false false totalShares = true := by
  unfold allowModule allowRouterWithdraw
  simp [hpos]

/-- Validated governance parameter updates preserve all safety bounds and strict tier ordering. -/
theorem gov_param_update_preserves_bounds (c : GovConfig)
    (h : GovConfigValid c = true) :
    c.bountyBps ≤ 5000 ∧
    100000000 ≤ c.minBondUm ∧
    c.bf16DriftPpm < c.fp8DriftPpm ∧
    c.fp8DriftPpm < c.q4DriftPpm := by
  unfold GovConfigValid at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  rcases h with ⟨⟨⟨⟨⟨hb, hbond⟩, _⟩, _⟩, _⟩, ⟨h1, h2⟩⟩
  exact ⟨hb, hbond, h1, h2⟩

end PenumbraV2.ComputePropAmm
