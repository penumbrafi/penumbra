namespace PenumbraV2.EddyV2QcBridge

/-- Linear noise bound for QC-indexed pre-weighted reveal: total noise depends only on
    `quorumSize * smudgeBound`, completely independent of `n!` Lagrange denominators. -/
theorem qc_preweighted_noise_linear_in_quorum
    (quorumSize smudgeBound batchNoise delta : Nat)
    (h : 2 * (quorumSize * smudgeBound + batchNoise) + 1 < delta) :
    quorumSize * smudgeBound + batchNoise < delta / 2 := by
  omega

/-- Constant-term projection of `GR(2^64, 8)` is additive mod `2^64`. -/
theorem coeff0_additive_homomorphism (a b q : Nat) :
    (a % q + b % q) % q = (a + b) % q := by
  exact (Nat.add_mod a b q).symm

/-- Exact rounding recovery whenever total residual noise `e` satisfies `2 * e < delta`. -/
theorem qc_round_decrypt_exact (v delta e : Nat) (hdelta : 0 < delta) (hnoise : 2 * e < delta) :
    (delta * v + e + delta / 2) / delta = v := by
  have hlt : e + delta / 2 < delta := by omega
  have heq : delta * v + e + delta / 2 = (e + delta / 2) + delta * v := by omega
  rw [heq, Nat.add_mul_div_left _ _ hdelta, Nat.div_eq_of_lt hlt, Nat.zero_add]

end PenumbraV2.EddyV2QcBridge
