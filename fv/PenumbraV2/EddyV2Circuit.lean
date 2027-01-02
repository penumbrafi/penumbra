import PenumbraV2.Field
import PenumbraV2.Gadgets
import PenumbraV2.EddyV2Mlwe

namespace PenumbraV2.EddyV2Circuit

/-! ## 1. Statement-digest binding for `eddy_circuit.rs` -/

/-- Canonical statement fields bound by the Eddy v2 circuit statement digest:
    `(epoch, pk_digest, ct_digest, swap_note_comm, tx_effect_hash)`. -/
structure EddyStmtFields where
  epoch : Nat
  pkDigest : List Nat
  ctDigest : List Nat
  swapNoteComm : List Nat
  txEffectHash : List Nat
  deriving DecidableEq, Repr

/-- Length-prefixed canonical statement encoding mirroring `eddy_circuit.rs`. -/
def encodeEddyStmt (s : EddyStmtFields) : List Nat :=
  [s.epoch, s.pkDigest.length] ++ s.pkDigest ++
  [s.ctDigest.length] ++ s.ctDigest ++
  [s.swapNoteComm.length] ++ s.swapNoteComm ++
  [s.txEffectHash.length] ++ s.txEffectHash

/-- Unprefixed concatenation encoding for fixed-width digests (e.g. 32 bytes or 4 `u64` words). -/
def encodeEddyStmtFixed (s : EddyStmtFields) : List Nat :=
  [s.epoch] ++ s.pkDigest ++ s.ctDigest ++ s.swapNoteComm ++ s.txEffectHash

/-- All four digest fields share a fixed word/byte length `digestLen` (e.g. `32` bytes or `4` words). -/
def HasFixedDigestLen (digestLen : Nat) (s : EddyStmtFields) : Prop :=
  s.pkDigest.length = digestLen ∧
  s.ctDigest.length = digestLen ∧
  s.swapNoteComm.length = digestLen ∧
  s.txEffectHash.length = digestLen

private theorem append_eq_of_length_eq {α : Type} {a b c d : List α}
    (hlen : a.length = c.length) (h : a ++ b = c ++ d) : a = c ∧ b = d := by
  induction a generalizing c with
  | nil =>
    cases c with
    | nil => exact ⟨rfl, h⟩
    | cons _ _ => cases hlen
  | cons x xs ih =>
    cases c with
    | nil => cases hlen
    | cons y ys =>
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨hxs, hbd⟩ := ih (Nat.succ.inj hlen) h.2
      exact ⟨by rw [h.1, hxs], hbd⟩

/-- **Theorem 1 (`eddy_stmt_digest_binds_fields`):**
    The length-prefixed statement encoding is strictly injective: distinct
    `(epoch, pk_digest, ct_digest, swap_note_comm, tx_effect_hash)` tuples always yield
    distinct encoded statements. -/
theorem eddy_stmt_digest_binds_fields
    (s1 s2 : EddyStmtFields)
    (h : encodeEddyStmt s1 = encodeEddyStmt s2) :
    s1 = s2 := by
  cases s1 with
  | mk e1 pk1 ct1 sn1 tx1 =>
    cases s2 with
    | mk e2 pk2 ct2 sn2 tx2 =>
      unfold encodeEddyStmt at h
      simp only [List.append_assoc, List.cons_append, List.nil_append, List.cons.injEq] at h
      obtain ⟨he, hpkLen, hrest1⟩ := h
      obtain ⟨hpk, hrest2⟩ := append_eq_of_length_eq hpkLen hrest1
      simp only [List.cons.injEq] at hrest2
      obtain ⟨hctLen, hrest3⟩ := hrest2
      obtain ⟨hct, hrest4⟩ := append_eq_of_length_eq hctLen hrest3
      simp only [List.cons.injEq] at hrest4
      obtain ⟨hsnLen, hrest5⟩ := hrest4
      obtain ⟨hsn, hrest6⟩ := append_eq_of_length_eq hsnLen hrest5
      simp only [List.cons.injEq] at hrest6
      obtain ⟨_, htx⟩ := hrest6
      subst he; subst hpk; subst hct; subst hsn; subst htx
      rfl

/-- Fixed-width corollary: when all four digests have a fixed length `digestLen`
    (such as 32 bytes or 4 `u64` words), unprefixed concatenation is strictly injective. -/
theorem eddy_stmt_fixed_binds_fields
    (digestLen : Nat) (s1 s2 : EddyStmtFields)
    (hs1 : HasFixedDigestLen digestLen s1)
    (hs2 : HasFixedDigestLen digestLen s2)
    (h : encodeEddyStmtFixed s1 = encodeEddyStmtFixed s2) :
    s1 = s2 := by
  cases s1 with
  | mk e1 pk1 ct1 sn1 tx1 =>
    cases s2 with
    | mk e2 pk2 ct2 sn2 tx2 =>
      obtain ⟨hpk1, hct1, hsn1, _⟩ := hs1
      obtain ⟨hpk2, hct2, hsn2, _⟩ := hs2
      unfold encodeEddyStmtFixed at h
      simp only [List.append_assoc, List.cons_append, List.nil_append, List.cons.injEq] at h
      obtain ⟨he, hrest1⟩ := h
      obtain ⟨hpk, hrest2⟩ := append_eq_of_length_eq (by rw [hpk1, hpk2]) hrest1
      obtain ⟨hct, hrest3⟩ := append_eq_of_length_eq (by rw [hct1, hct2]) hrest2
      obtain ⟨hsn, htx⟩ := append_eq_of_length_eq (by rw [hsn1, hsn2]) hrest3
      subst he; subst hpk; subst hct; subst hsn; subst htx
      rfl

/-- Under any collision-resistant (injective) digest function, matching statement digests
    forces full equality of all bound statement fields. -/
theorem eddy_stmt_digest_hash_binds_fields
    (hash : List Nat → Nat)
    (hinj : Function.Injective hash)
    (s1 s2 : EddyStmtFields)
    (h : hash (encodeEddyStmt s1) = hash (encodeEddyStmt s2)) :
    s1 = s2 :=
  eddy_stmt_digest_binds_fields s1 s2 (hinj h)

/-! ## 2. `n`-bit and 64-bit ripple-carry modular addition -/

/-- Exact `n`-bit little-endian binary encoding of a natural number `x` (mod `2^n`). -/
def toBitsLE : Nat → Nat → List Bool
  | 0, _ => []
  | n + 1, x => (x % 2 == 1) :: toBitsLE n (x / 2)

private theorem toBitsLE_length (n x : Nat) : (toBitsLE n x).length = n := by
  induction n generalizing x with
  | zero => rfl
  | succ n ih =>
    simp [toBitsLE, ih]

private theorem bitsNat_toBitsLE (n x : Nat) :
    GF128.bitsNat (toBitsLE n x) = x % 2 ^ n := by
  induction n generalizing x with
  | zero =>
    simp [toBitsLE, GF128.bitsNat]
    omega
  | succ n ih =>
    simp only [toBitsLE, GF128.bitsNat, ih, Nat.pow_succ]
    have hbit : (if (x % 2 == 1) = true then 1 else 0) = x % 2 := by
      have : x % 2 = 0 ∨ x % 2 = 1 := by omega
      rcases this with h0 | h1
      · simp [h0]
      · simp [h1]
    rw [hbit]
    have hmod_step : x % (2 ^ n * 2) = x % 2 + 2 * ((x / 2) % 2 ^ n) := by
      rw [Nat.mul_comm (2 ^ n) 2, Nat.mod_mul]
    exact hmod_step.symm

private theorem bitsNat_lt_pow (bs : List Bool) :
    GF128.bitsNat bs < 2 ^ bs.length := by
  induction bs with
  | nil =>
    simp [GF128.bitsNat]
  | cons b bs ih =>
    simp only [GF128.bitsNat, List.length_cons, Nat.pow_succ]
    cases b <;> simp only [Bool.false_eq_true, ↓reduceIte] <;> omega

/-- Truncated `n`-bit ripple-carry addition dropping the carry-out bit,
    reusing `PenumbraV2.addBitsSpec` from `PenumbraV2.Gadgets`. -/
def rippleAddModN (n a b : Nat) : Nat :=
  GF128.bitsNat (addBitsSpec false (toBitsLE n a) (toBitsLE n b)).1

/-- Truncated 64-bit ripple-carry addition dropping the carry-out bit. -/
def rippleAddMod64 (a b : Nat) : Nat :=
  rippleAddModN 64 a b

/-- Bit-vector form: for any equal-length `n`-bit inputs `aBits, bBits`, dropping the
    carry-out of `addBitsSpec false aBits bBits` yields `(bitsNat aBits + bitsNat bBits) % 2^n`. -/
theorem modN_add_truncates_cleanly_bits
    (n : Nat) (aBits bBits : List Bool)
    (ha : aBits.length = n) (hb : bBits.length = n) :
    GF128.bitsNat (addBitsSpec false aBits bBits).1 =
      (GF128.bitsNat aBits + GF128.bitsNat bBits) % 2 ^ n := by
  have hsound := addBitsSpec_sound false aBits bBits (by rw [ha, hb])
  rw [ha] at hsound
  obtain ⟨hslen, hval⟩ := hsound
  simp only [bitNat, Bool.false_eq_true, ↓reduceIte, Nat.add_zero] at hval
  have hslt : GF128.bitsNat (addBitsSpec false aBits bBits).1 < 2 ^ n := by
    have h := bitsNat_lt_pow (addBitsSpec false aBits bBits).1
    rw [hslen] at h
    exact h
  have heq : GF128.bitsNat aBits + GF128.bitsNat bBits =
      GF128.bitsNat (addBitsSpec false aBits bBits).1 +
        2 ^ n * bitNat (addBitsSpec false aBits bBits).2 := hval.symm
  rw [heq, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hslt]

/-- General `n`-bit natural-number theorem: for all `a, b < 2^n`, the `n`-bit truncated
    ripple-carry adder computes `(a + b) % 2^n`. -/
theorem modN_add_truncates_cleanly (n a b : Nat) (ha : a < 2 ^ n) (hb : b < 2 ^ n) :
    rippleAddModN n a b = (a + b) % 2 ^ n := by
  unfold rippleAddModN
  rw [modN_add_truncates_cleanly_bits n (toBitsLE n a) (toBitsLE n b)
        (toBitsLE_length n a) (toBitsLE_length n b)]
  rw [bitsNat_toBitsLE n a, bitsNat_toBitsLE n b, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb]

/-- **Theorem 2 (`mod64_add_truncates_cleanly`):**
    For all `a, b < 2^64`, the 64-bit truncated ripple-carry adder output (dropping carry-out
    at bit 64) equals `(a + b) % 2^64` (i.e. `% PenumbraV2.EddyV2Mlwe.qMod`). -/
theorem mod64_add_truncates_cleanly (a b : Nat) (ha : a < 2 ^ 64) (hb : b < 2 ^ 64) :
    rippleAddMod64 a b = (a + b) % 2 ^ 64 :=
  modN_add_truncates_cleanly 64 a b ha hb

/-! ## 3. Bit-width range checks for shifted and signed noise values -/

/-- **Theorem 3 (`eddy_noise_bound_fits_u64`):**
    A `k`-bit unsigned range check on the shifted noise encoding `u = e + B`
    (with `k ≤ 64`, `e ∈ [-B, B]`, `B < 2^63`, `B < 2^k`, and `u < 2^k`) enforces
    `e.natAbs < 2^k`, `e.natAbs ≤ B`, `u ≤ 2 * B`, `2 * B < 2^64`, and `u < 2^64`.

    Note: the hypothesis `B < 2^k` (automatically satisfied when `2 * B < 2^k`) is
    strictly necessary for `e.natAbs < 2^k`, since for negative `e = -B` we have
    `u = 0 < 2^k` regardless of how large `B` is. -/
theorem eddy_noise_bound_fits_u64
    (k B u : Nat) (e : Int)
    (hk : k ≤ 64)
    (hB63 : B < 2 ^ 63)
    (hBk : B < 2 ^ k)
    (hLo : -(B : Int) ≤ e)
    (hHi : e ≤ (B : Int))
    (hu_eq : (u : Int) = e + (B : Int))
    (hu_lt : u < 2 ^ k) :
    e.natAbs < 2 ^ k ∧
    e.natAbs ≤ B ∧
    u ≤ 2 * B ∧
    2 * B < 2 ^ 64 ∧
    u < 2 ^ 64 := by
  have hpow : 2 ^ k ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) hk
  have h2B : 2 * B < 2 ^ 64 := by omega
  have hnatAbs_le_B : e.natAbs ≤ B := by omega
  refine ⟨by omega, hnatAbs_le_B, by omega, h2B, Nat.lt_of_lt_of_le hu_lt hpow⟩

/-- Variant when `2 * B < 2^k` holds for the shifted range `[0, 2B]`:
    the shifted bound `u ≤ 2 * B` directly yields `u < 2^k`, `e.natAbs < 2^k`,
    `e.natAbs ≤ B`, and `2 * B < 2^64`. -/
theorem eddy_noise_bound_shifted_range
    (k B u : Nat) (e : Int)
    (hk : k ≤ 64)
    (hB63 : B < 2 ^ 63)
    (h2Bk : 2 * B < 2 ^ k)
    (hLo : -(B : Int) ≤ e)
    (hu_eq : (u : Int) = e + (B : Int))
    (hu_le : u ≤ 2 * B) :
    e.natAbs ≤ B ∧ e.natAbs < 2 ^ k ∧ 2 * B < 2 ^ 64 ∧ u < 2 ^ k := by
  have hpow : 2 ^ k ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) hk
  have h2B64 : 2 * B < 2 ^ 64 := Nat.lt_of_lt_of_le h2Bk hpow
  refine ⟨by omega, by omega, h2B64, by omega⟩

/-- Bit-vector range check variant: if `uBits` is a `k`-bit vector (`k ≤ 64`) representing
    `u = e + B` with `u ≤ 2 * B` and `B < 2^63`, then `e.natAbs ≤ B`, `2 * B < 2^64`,
    and `u < 2^64`. -/
theorem eddy_noise_range_check_u64_bits
    (k B : Nat) (e : Int) (uBits : List Bool)
    (hk : k ≤ 64)
    (hB63 : B < 2 ^ 63)
    (hlen : uBits.length = k)
    (hu_eq : (GF128.bitsNat uBits : Int) = e + (B : Int))
    (hLo : -(B : Int) ≤ e)
    (hu_le : GF128.bitsNat uBits ≤ 2 * B) :
    e.natAbs ≤ B ∧ 2 * B < 2 ^ 64 ∧ GF128.bitsNat uBits < 2 ^ 64 := by
  have hlt_k : GF128.bitsNat uBits < 2 ^ k := by
    have h := bitsNat_lt_pow uBits
    rw [hlen] at h
    exact h
  have hpow : 2 ^ k ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) hk
  refine ⟨by omega, by omega, Nat.lt_of_lt_of_le hlt_k hpow⟩

/-- Direct sign-magnitude variant: a `k`-bit (`k ≤ 64`) unsigned magnitude witness for `e`
    enforces `e.natAbs < 2^k` and `e.natAbs < 2^64`. -/
theorem eddy_noise_bound_sign_mag_fits_u64
    (k : Nat) (e : Int) (magBits : List Bool)
    (hk : k ≤ 64)
    (hlen : magBits.length = k)
    (he : e.natAbs = GF128.bitsNat magBits) :
    e.natAbs < 2 ^ k ∧ e.natAbs < 2 ^ 64 := by
  have hlt : e.natAbs < 2 ^ k := by
    rw [he]
    have h := bitsNat_lt_pow magBits
    rw [hlen] at h
    exact h
  have hpow : 2 ^ k ≤ 2 ^ 64 := Nat.pow_le_pow_right (by decide) hk
  exact ⟨hlt, Nat.lt_of_lt_of_le hlt hpow⟩

/-! ## 4. Shifted noise recovery modulo `2^64` -/

/-- **Theorem 4 (`eddy_shifted_noise_mod64_eq`):**
    Adding the precomputed constant `2^64 - B` to the shifted witness `u = (e + B).toNat`
    and truncating modulo `2^64` recovers the exact canonical residue `e mod 2^64`
    for every `e ∈ [-B, B]` with `B < 2^63`. -/
theorem eddy_shifted_noise_mod64_eq
    (B : Nat) (e : Int)
    (hB63 : B < 2 ^ 63)
    (hLo : -(B : Int) ≤ e)
    (hHi : e ≤ (B : Int)) :
    let u : Nat := (e + (B : Int)).toNat
    (u + (2 ^ 64 - B)) % 2 ^ 64 = (e % (2 ^ 64 : Int)).toNat := by
  dsimp only
  have hsum_nn : 0 ≤ e + (B : Int) := by omega
  have hcast : (((e + (B : Int)).toNat + (2 ^ 64 - B) : Nat) : Int) = e + (2 ^ 64 : Int) := by
    omega
  by_cases hneg : e < 0
  · have hpos : 0 ≤ e + (2 ^ 64 : Int) := by omega
    have hlt : e + (2 ^ 64 : Int) < (2 ^ 64 : Int) := by omega
    have hnat_lt : (e + (B : Int)).toNat + (2 ^ 64 - B) < 2 ^ 64 := by omega
    rw [Nat.mod_eq_of_lt hnat_lt]
    have hmod_int : e % (2 ^ 64 : Int) = e + (2 ^ 64 : Int) := by
      have h1 : (e + (2 ^ 64 : Int)) % (2 ^ 64 : Int) = e % (2 ^ 64 : Int) := by
        rw [Int.add_emod_right]
      rw [← h1, Int.emod_eq_of_lt hpos hlt]
    rw [hmod_int]
    omega
  · have he_nn : 0 ≤ e := by omega
    have he_lt : e < (2 ^ 64 : Int) := by omega
    have hmod_int : e % (2 ^ 64 : Int) = e := Int.emod_eq_of_lt he_nn he_lt
    rw [hmod_int]
    have hnat_eq : (e + (B : Int)).toNat + (2 ^ 64 - B) = e.toNat + 2 ^ 64 := by omega
    rw [hnat_eq, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]

/-! ## 5. Linear offset identity for `c2` encryption equation -/

/-- **Theorem 5 (`eddy_c2_linear_offset_eq`):**
    Scalar algebraic identity matching the shifted-witness rewrite of the `c2` equation:
    when `u = r + B_r` and `u_e2 = e2 + B_e2`,
    `r * b + e2 + delta * v ≡ (-B_r * b - B_e2) + u * b + u_e2 + delta * v (mod 2^64)`. -/
theorem eddy_c2_linear_offset_eq
    (r b e2 delta v B_r B_e2 : Int) :
    let u := r + B_r
    let u_e2 := e2 + B_e2
    (r * b + e2 + delta * v) % PenumbraV2.EddyV2Mlwe.qModInt =
      ((-B_r * b - B_e2) + u * b + u_e2 + delta * v) % PenumbraV2.EddyV2Mlwe.qModInt := by
  dsimp only
  congr 1
  rw [Int.add_mul, Int.neg_mul]
  omega

/-- Sum of a list of integers (helper for the vector `c2` identity). -/
def sumInt : List Int → Int
  | [] => 0
  | x :: xs => x + sumInt xs

/-- Shifted dot-product helper: `<r + B_r, b> = <r, b> + B_r * Σ b_i`. -/
private theorem dotInt_shift_const (r b : List Int) (B_r : Int)
    (hlen : r.length = b.length) :
    PenumbraV2.EddyV2Mlwe.dotInt (r.map (· + B_r)) b =
      PenumbraV2.EddyV2Mlwe.dotInt r b + B_r * sumInt b := by
  induction r generalizing b with
  | nil =>
    cases b with
    | nil => simp [PenumbraV2.EddyV2Mlwe.dotInt, sumInt]
    | cons _ _ => cases hlen
  | cons ri rs ih =>
    cases b with
    | nil => cases hlen
    | cons bi bs =>
      have hlen' : rs.length = bs.length := Nat.succ.inj hlen
      simp only [List.map_cons, PenumbraV2.EddyV2Mlwe.dotInt, sumInt,
                 ih bs hlen', Int.add_mul, Int.mul_add]
      omega

/-- Vector form of `eddy_c2_linear_offset_eq`: for `u_i = r_i + B_r` and `u_e2 = e2 + B_e2`,
    `<r, b> + e2 + delta * v ≡ (-B_r * Σ b_i - B_e2) + <u, b> + u_e2 + delta * v (mod 2^64)`. -/
theorem eddy_c2_linear_offset_vec_eq
    (r b : List Int) (e2 delta v B_r B_e2 : Int)
    (hlen : r.length = b.length) :
    let u := r.map (· + B_r)
    let u_e2 := e2 + B_e2
    (PenumbraV2.EddyV2Mlwe.dotInt r b + e2 + delta * v) % PenumbraV2.EddyV2Mlwe.qModInt =
      ((-B_r * sumInt b - B_e2) + PenumbraV2.EddyV2Mlwe.dotInt u b + u_e2 + delta * v) %
        PenumbraV2.EddyV2Mlwe.qModInt := by
  dsimp only
  congr 1
  rw [dotInt_shift_const r b B_r hlen, Int.neg_mul]
  omega

end PenumbraV2.EddyV2Circuit
