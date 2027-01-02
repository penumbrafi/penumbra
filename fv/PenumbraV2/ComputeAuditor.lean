namespace PenumbraV2.ComputeAuditor

def maxAuditorBountyBps : Nat := 5000

def slashAmount (bond slashBps : Nat) : Nat :=
  (bond * Nat.min slashBps 10000) / 10000

def auditorBounty (slashed bountyBps : Nat) : Nat :=
  (slashed * Nat.min bountyBps maxAuditorBountyBps) / 10000

def poolRecovery (slashed bountyBps : Nat) : Nat :=
  slashed - auditorBounty slashed bountyBps

inductive Verdict where
  | honest
  | slashable
  deriving DecidableEq

def evalVerdict (drift cap : Nat) : Verdict :=
  if drift ≤ cap then .honest else .slashable

theorem honest_provider_never_slashed (drift cap : Nat) (h : drift ≤ cap) :
    evalVerdict drift cap = .honest := by
  unfold evalVerdict
  rw [if_pos h]

theorem slash_split_exact_conservation (slashed bountyBps : Nat) (_h : bountyBps ≤ maxAuditorBountyBps) :
    auditorBounty slashed bountyBps + poolRecovery slashed bountyBps = slashed := by
  have hle : auditorBounty slashed bountyBps ≤ slashed := by
    unfold auditorBounty maxAuditorBountyBps
    have hmin : Nat.min bountyBps 5000 ≤ 10000 :=
      Nat.le_trans (Nat.min_le_right bountyBps 5000) (by decide)
    calc (slashed * Nat.min bountyBps 5000) / 10000
        ≤ (slashed * 10000) / 10000 := Nat.div_le_div_right (Nat.mul_le_mul_left slashed hmin)
      _ = slashed := Nat.mul_div_cancel slashed (by decide)
  unfold poolRecovery
  omega

theorem drift_cap_strict_ordering (bf16 fp8 q4 : Nat)
    (h1 : bf16 < fp8) (h2 : fp8 < q4) : bf16 < q4 :=
  Nat.lt_trans h1 h2

end PenumbraV2.ComputeAuditor
