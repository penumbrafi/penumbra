namespace PenumbraV2.ComputeAuditor

def auditorBountyBps : Nat := 2000

def slashAmount (bond slashBps : Nat) : Nat :=
  (bond * Nat.min slashBps 10000) / 10000

def auditorBounty (slashed : Nat) : Nat :=
  (slashed * auditorBountyBps) / 10000

def poolRecovery (slashed : Nat) : Nat :=
  slashed - auditorBounty slashed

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

theorem slash_split_exact_conservation (slashed : Nat) :
    auditorBounty slashed + poolRecovery slashed = slashed := by
  have hle : auditorBounty slashed ≤ slashed := by
    unfold auditorBounty auditorBountyBps
    omega
  unfold poolRecovery
  omega

theorem drift_cap_strict_ordering (bf16 fp8 q4 : Nat)
    (h1 : bf16 < fp8) (h2 : fp8 < q4) : bf16 < q4 :=
  Nat.lt_trans h1 h2

end PenumbraV2.ComputeAuditor
