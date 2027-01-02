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

/-- Exact rounding recovery for signed residual noise `e : Int` (including negative noise).
    Whenever `delta > 0`, `-(delta / 2 : Int) ≤ e`, and `e + (delta / 2 : Int) < delta`,
    Euclidean division `(delta * v + e + delta / 2) / delta` recovers `v` exactly. -/
theorem qc_round_decrypt_exact_signed
    (v delta : Nat) (e : Int)
    (hdelta : 0 < delta)
    (hlo : -(delta / 2 : Int) ≤ e)
    (hhi : e + (delta / 2 : Int) < (delta : Int)) :
    (((delta : Int) * (v : Int) + e + (delta / 2 : Int)) / (delta : Int)) = (v : Int) := by
  let r : Nat := (e + (delta / 2 : Int)).toNat
  have hr_eq : (r : Int) = e + (delta / 2 : Int) := by omega
  have hr_lt : r < delta := by omega
  have heq : (delta : Int) * (v : Int) + e + (delta / 2 : Int) =
      ((r + delta * v : Nat) : Int) := by
    rw [Int.natCast_add, Int.natCast_mul, hr_eq]
    omega
  rw [heq, ← Int.natCast_ediv, Nat.add_mul_div_left r v hdelta,
      Nat.div_eq_of_lt hr_lt, Nat.zero_add]

/-- Exact wrap-around recovery at `batch_sum = 0` with negative residual noise `e < 0`
    (matching `u64::wrapping_add(noisy, delta / 2) / delta` in `eddy_v2::round_decrypt`). -/
theorem qc_round_decrypt_zero_negative_wrap
    (q delta : Nat) (e : Int)
    (_hq : 0 < q)
    (hdelta : 0 < delta)
    (hdlt : delta ≤ q)
    (hneg : e < 0)
    (hbound : -(delta / 2 : Int) ≤ e) :
    ((((((0 : Int) + e) % (q : Int)) + (delta / 2 : Int)) % (q : Int)) / (delta : Int)) = 0 := by
  have hsum_nonneg : 0 ≤ e + (delta / 2 : Int) := by omega
  have hsum_lt_delta : e + (delta / 2 : Int) < (delta : Int) := by omega
  have hsum_lt_q : e + (delta / 2 : Int) < (q : Int) := by omega
  have hmod_eq : ((0 + e) % (q : Int) + (delta / 2 : Int)) % (q : Int) =
      e + (delta / 2 : Int) := by
    rw [Int.zero_add, Int.add_emod, Int.emod_emod, ← Int.add_emod]
    exact Int.emod_eq_of_lt hsum_nonneg hsum_lt_q
  let r : Nat := (e + (delta / 2 : Int)).toNat
  have hr_eq : (r : Int) = e + (delta / 2 : Int) := by omega
  have hr_lt : r < delta := by omega
  rw [hmod_eq, ← hr_eq, ← Int.natCast_ediv, Nat.div_eq_of_lt hr_lt]
  rfl

end PenumbraV2.EddyV2QcBridge
