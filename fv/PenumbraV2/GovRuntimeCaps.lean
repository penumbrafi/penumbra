namespace PenumbraV2.GovRuntimeCaps

/-- Runtime block-cap and feature-flag subset of `PqGovernanceConfig`
    mirroring `crates/pq/pq-pool/src/pool.rs`. -/
structure GovCapsConfig where
  maxBlockPqTxs : Nat
  maxBlockPqBytes : Nat
  acActivationEpoch : Option Nat
  feeMarket2dEnabled : Bool
  configVersion : Nat
  deriving DecidableEq, Repr

/-- Default runtime cap configuration matching `PqGovernanceConfig::default()`. -/
def defaultConfig : GovCapsConfig :=
  { maxBlockPqTxs := 64
    maxBlockPqBytes := 8388608
    acActivationEpoch := none
    feeMarket2dEnabled := false
    configVersion := 0 }

/-- Validation predicate enforcing hard safety bounds on `maxBlockPqTxs` (`16..=512`)
    and `maxBlockPqBytes` (`1 MiB..=32 MiB`), mirroring `PqGovernanceConfig::validate`. -/
def validateCaps (cfg : GovCapsConfig) : Bool :=
  decide
    (16 ≤ cfg.maxBlockPqTxs ∧ cfg.maxBlockPqTxs ≤ 512 ∧
     1048576 ≤ cfg.maxBlockPqBytes ∧ cfg.maxBlockPqBytes ≤ 33554432)

/-- Apply a candidate governance config update, monotonically bumping `configVersion`
    iff `validateCaps next` holds. Mirrors `GovProposalRegistry::apply_governance_config`. -/
def applyGovernanceConfig (cur next : GovCapsConfig) : Option GovCapsConfig :=
  if validateCaps next then
    some { next with configVersion := cur.configVersion + 1 }
  else
    none

/-- The default runtime cap configuration satisfies `validateCaps`. -/
theorem default_caps_valid : validateCaps defaultConfig = true := by
  decide

/-- Any configuration accepted by `validateCaps` satisfies both tx-count and byte-size bounds. -/
theorem validate_caps_implies_bounds (cfg : GovCapsConfig) (h : validateCaps cfg = true) :
    16 ≤ cfg.maxBlockPqTxs ∧ cfg.maxBlockPqTxs ≤ 512 ∧
    1048576 ≤ cfg.maxBlockPqBytes ∧ cfg.maxBlockPqBytes ≤ 33554432 := by
  unfold validateCaps at h
  exact decide_eq_true_eq.mp h

/-- Any accepted `applyGovernanceConfig` transition bumps `configVersion` by 1 and yields
    a configuration that still satisfies `validateCaps`. -/
theorem apply_config_bumps_version (cur next applied : GovCapsConfig)
    (h : applyGovernanceConfig cur next = some applied) :
    applied.configVersion = cur.configVersion + 1 ∧ validateCaps applied = true := by
  unfold applyGovernanceConfig at h
  split at h
  · rename_i hValid
    cases h
    exact ⟨rfl, by simpa [validateCaps] using hValid⟩
  · cases h

end PenumbraV2.GovRuntimeCaps
