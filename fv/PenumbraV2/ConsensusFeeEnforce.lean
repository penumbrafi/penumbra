namespace PenumbraV2.ConsensusFeeEnforce

def admitTx (enabled : Bool) (baseFee paid : Nat) : Bool :=
  if enabled then paid ≥ baseFee else true

def effectiveCaps (govVersion govTxs govBytes envTxs envBytes : Nat) : Nat × Nat :=
  if govVersion > 0 then (govTxs, govBytes) else (envTxs, envBytes)

/-- When the 2D fee market is active with positive base fee, a 0-fee Byzantine leader tx is rejected. -/
theorem byzantine_zero_fee_rejected (baseFee : Nat) (hpos : 0 < baseFee) :
    admitTx true baseFee 0 = false := by
  unfold admitTx
  simp [Nat.not_le.mpr hpos]

/-- When governance config has been activated (`govVersion > 0`), governance caps override env vars. -/
theorem gov_caps_override_env_when_active
    (govVersion govTxs govBytes envTxs envBytes : Nat)
    (hact : govVersion > 0) :
    effectiveCaps govVersion govTxs govBytes envTxs envBytes = (govTxs, govBytes) := by
  unfold effectiveCaps
  simp [hact]

/-- When the 2D fee market is disabled, legacy admission accepts every fee including 0. -/
theorem disabled_fee_market_admits_all (baseFee paid : Nat) :
    admitTx false baseFee paid = true := by
  rfl

end PenumbraV2.ConsensusFeeEnforce
