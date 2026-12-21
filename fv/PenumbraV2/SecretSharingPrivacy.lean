namespace PenumbraV2.SecretSharingPrivacy

/-!
  Information-Theoretic Non-Leakage & Malicious-Security Proofs for:
  1. Shamir secret sharing t-privacy over characteristic-2 fields (GF(2^32)).
  2. Joint ZODA-VSS t-privacy including public blinded check polynomials Q_m(x).
  3. Beaver multiplication opening secrecy (masking bijection).
  4. Bar-Ilan–Beaver inversion opening secrecy for nonzero inputs (bijection on F^×).
  5. Bar-Ilan–Beaver exact 1-bit zero-input leakage boundary (why abort fail-closed).
  6. Beaver triple sacrifice soundness (`σ = α·(c + a·b)` detects corrupted triples).

  Pure Lean 4 only — zero Mathlib, zero `sorryAx`, zero custom axioms.
-/

/-- Characteristic-2 field interface modeling `GF(2^32)` with multiplicative inverse. -/
structure Char2FieldInv (α : Type) where
  add : α → α → α
  mul : α → α → α
  inv : α → α
  zero : α
  one : α
  add_comm : ∀ x y, add x y = add y x
  add_assoc : ∀ x y z, add (add x y) z = add x (add y z)
  add_self : ∀ x, add x x = zero
  add_zero : ∀ x, add x zero = x
  mul_comm : ∀ x y, mul x y = mul y x
  mul_assoc : ∀ x y z, mul (mul x y) z = mul x (mul y z)
  mul_one : ∀ x, mul x one = x
  mul_zero : ∀ x, mul x zero = zero
  mul_add : ∀ x y z, mul x (add y z) = add (mul x y) (mul x z)
  mul_inv_cancel : ∀ x, x ≠ zero → mul x (inv x) = one

section Helpers
variable {α : Type} (F : Char2FieldInv α)

private theorem zero_add (x : α) : F.add F.zero x = x := by
  rw [F.add_comm, F.add_zero]

private theorem one_mul (x : α) : F.mul F.one x = x := by
  rw [F.mul_comm, F.mul_one]

private theorem zero_mul (x : α) : F.mul F.zero x = F.zero := by
  rw [F.mul_comm, F.mul_zero]

private theorem add_mul (x y z : α) : F.mul (F.add x y) z = F.add (F.mul x z) (F.mul y z) := by
  rw [F.mul_comm (F.add x y) z, F.mul_add, F.mul_comm z x, F.mul_comm z y]

private theorem add_self_cancel (x y : α) : F.add (F.add x y) y = x := by
  rw [F.add_assoc, F.add_self, F.add_zero]

private theorem add_mid (p q r s : α) :
    F.add (F.add p q) (F.add r s) = F.add (F.add p r) (F.add q s) := by
  rw [F.add_assoc p q (F.add r s)]
  rw [← F.add_assoc q r s]
  rw [F.add_comm q r]
  rw [F.add_assoc r q s]
  rw [← F.add_assoc p r (F.add q s)]

private theorem no_zero_divisors (x y : α) (hx : x ≠ F.zero) (hxy : F.mul x y = F.zero) :
    y = F.zero := by
  have h1 : F.mul (F.inv x) (F.mul x y) = F.mul (F.inv x) F.zero := congrArg (F.mul (F.inv x)) hxy
  rw [F.mul_zero, ← F.mul_assoc, F.mul_comm (F.inv x) x, F.mul_inv_cancel x hx, one_mul] at h1
  exact h1

private theorem add_eq_zero_iff (x y : α) : F.add x y = F.zero ↔ x = y := by
  constructor
  · intro h
    have h1 := congrArg (fun z => F.add z y) h
    rw [add_self_cancel F x y, zero_add] at h1
    exact h1
  · intro h
    rw [h, F.add_self]

/-- Vanishing polynomial `∏_{x_j ∈ xs} (1 + x · x_j⁻¹)` over a list of adversary points. -/
def vanishPoly : List α → α → α
  | [], _ => F.one
  | xj :: rest, x => F.mul (F.add F.one (F.mul x (F.inv xj))) (vanishPoly rest x)

private theorem vanishPoly_at_zero (xs : List α) : vanishPoly F xs F.zero = F.one := by
  induction xs with
  | nil => rfl
  | cons xj rest ih =>
    simp only [vanishPoly, zero_mul F, F.add_zero, one_mul F, ih]

private theorem vanishPoly_at_mem (xs : List α) (xj : α)
    (hmem : xj ∈ xs) (hnz : ∀ y ∈ xs, y ≠ F.zero) :
    vanishPoly F xs xj = F.zero := by
  induction xs with
  | nil => cases hmem
  | cons hd tl ih =>
    simp only [vanishPoly]
    cases hmem with
    | head =>
      have hhd : xj ≠ F.zero := hnz xj (List.mem_cons_self ..)
      rw [F.mul_inv_cancel xj hhd, F.add_self, zero_mul F]
    | tail _ htl =>
      have hrest : vanishPoly F tl xj = F.zero :=
        ih htl (fun y hy => hnz y (List.mem_cons_of_mem hd hy))
      rw [hrest, F.mul_zero]

/-- Secret-shifting delta polynomial: `Δ(x) = (s2 + s1) * ∏_{x_j ∈ xs} (1 + x · x_j⁻¹)`. -/
def shiftDelta (xs : List α) (s1 s2 x : α) : α :=
  F.mul (F.add s2 s1) (vanishPoly F xs x)

private theorem shiftDelta_at_zero (xs : List α) (s1 s2 : α) :
    shiftDelta F xs s1 s2 F.zero = F.add s2 s1 := by
  simp only [shiftDelta, vanishPoly_at_zero F, F.mul_one]

private theorem shiftDelta_at_mem (xs : List α) (s1 s2 xj : α)
    (hmem : xj ∈ xs) (hnz : ∀ y ∈ xs, y ≠ F.zero) :
    shiftDelta F xs s1 s2 xj = F.zero := by
  simp only [shiftDelta, vanishPoly_at_mem F xs xj hmem hnz, F.mul_zero]

end Helpers

-- ---------------------------------------------------------------------------
-- 1. Shamir t-Privacy Bijection
-- ---------------------------------------------------------------------------

/-- Theorem 1: For any list `xs` of nonzero adversary evaluation points and any two secrets
    `s1, s2`, the map `P ↦ P + Δ` is an involution (bijection) sending `P(0) = s1` to `P'(0) = s2`
    while keeping EVERY adversary share `P'(x_j) = P(x_j)` bit-for-bit identical. -/
theorem shamir_t_privacy_bijection {α : Type} (F : Char2FieldInv α)
    (xs : List α) (hnz : ∀ y ∈ xs, y ≠ F.zero) (s1 s2 : α) :
    let shift : (α → α) → (α → α) := fun P x => F.add (P x) (shiftDelta F xs s1 s2 x)
    (∀ P, shift (shift P) = P) ∧
    (∀ P, P F.zero = s1 →
      shift P F.zero = s2 ∧ (∀ xj ∈ xs, shift P xj = P xj)) := by
  intro shift
  refine ⟨?_, ?_⟩
  · intro P
    funext x
    simp only [shift, add_self_cancel F]
  · intro P hP0
    constructor
    · simp only [shift, hP0, shiftDelta_at_zero F]
      rw [F.add_comm s2 s1, ← F.add_assoc, F.add_self, zero_add F]
    · intro xj hmem
      simp only [shift, shiftDelta_at_mem F xs s1 s2 xj hmem hnz, F.add_zero]

-- ---------------------------------------------------------------------------
-- 2. Joint ZODA-VSS + Check-Polynomial t-Privacy Bijection
-- ---------------------------------------------------------------------------

/-- Theorem 2: For any coalition of nonzero adversary points `xs`, any check multiplier `αc`,
    and any two secrets `s1, s2`, the joint map `(P, B) ↦ (P + Δ, B + αc·Δ)` is an involution
    (bijection) that sends `P(0) = s1` to `P'(0) = s2` while keeping:
      (a) all adversary secret shares `P'(x_j) = P(x_j)` identical,
      (b) all adversary blinding shares `B'(x_j) = B(x_j)` identical, AND
      (c) the ENTIRE public ZODA-VSS check polynomial `Q'(x) = B'(x) + αc·P'(x) = Q(x)`
          identical at every evaluation point `x`! -/
theorem zoda_vss_joint_t_privacy_bijection {α : Type} (F : Char2FieldInv α)
    (xs : List α) (hnz : ∀ y ∈ xs, y ≠ F.zero) (αc s1 s2 : α) :
    let shiftPair : ((α → α) × (α → α)) → ((α → α) × (α → α)) :=
      fun pb =>
        (fun x => F.add (pb.1 x) (shiftDelta F xs s1 s2 x),
         fun x => F.add (pb.2 x) (F.mul αc (shiftDelta F xs s1 s2 x)))
    (∀ pb, shiftPair (shiftPair pb) = pb) ∧
    (∀ P B, P F.zero = s1 →
      let pb' := shiftPair (P, B)
      pb'.1 F.zero = s2 ∧
      (∀ xj ∈ xs, pb'.1 xj = P xj) ∧
      (∀ xj ∈ xs, pb'.2 xj = B xj) ∧
      (∀ x, F.add (pb'.2 x) (F.mul αc (pb'.1 x)) = F.add (B x) (F.mul αc (P x)))) := by
  intro shiftPair
  refine ⟨?_, ?_⟩
  · intro ⟨P, B⟩
    apply Prod.ext
    · funext x; simp only [shiftPair, add_self_cancel F]
    · funext x; simp only [shiftPair, add_self_cancel F]
  · intro P B hP0 pb'
    refine ⟨?_, ?_, ?_, ?_⟩
    · simp only [pb', shiftPair, hP0, shiftDelta_at_zero F]
      rw [F.add_comm s2 s1, ← F.add_assoc, F.add_self, zero_add F]
    · intro xj hmem
      simp only [pb', shiftPair, shiftDelta_at_mem F xs s1 s2 xj hmem hnz, F.add_zero]
    · intro xj hmem
      simp only [pb', shiftPair, shiftDelta_at_mem F xs s1 s2 xj hmem hnz, F.mul_zero, F.add_zero]
    · intro x
      simp only [pb', shiftPair, F.mul_add]
      rw [add_mid F, F.add_self, F.add_zero]

-- ---------------------------------------------------------------------------
-- 3. Beaver Opening Masking Bijection
-- ---------------------------------------------------------------------------

/-- Theorem 3: For any secrets `(x, y)`, the Beaver masking map `(a, b) ↦ (x + a, y + b)` is an
    involution (bijection) on `α × α`, so uniform masks hide `(x, y)` completely. -/
theorem beaver_open_zero_leak_bijection {α : Type} (F : Char2FieldInv α) (x y : α) :
    let mask : α × α → α × α := fun ab => (F.add x ab.1, F.add y ab.2)
    (∀ ab, mask (mask ab) = ab) ∧ (∀ de, ∃ ab, mask ab = de) := by
  intro mask
  have hinv : ∀ ab, mask (mask ab) = ab := by
    intro ⟨a, b⟩
    apply Prod.ext
    · simp only [mask]; rw [← F.add_assoc, F.add_self, zero_add F]
    · simp only [mask]; rw [← F.add_assoc, F.add_self, zero_add F]
  exact ⟨hinv, fun de => ⟨mask de, hinv de⟩⟩

-- ---------------------------------------------------------------------------
-- 4. Bar-Ilan–Beaver Inversion Opening Secrecy (Nonzero Inputs)
-- ---------------------------------------------------------------------------

/-- Theorem 4: For any nonzero `x`, multiplication `r ↦ x * r` is a bijection on nonzero field
    elements (with explicit inverse `u ↦ x⁻¹ * u`), so uniform nonzero `r` hides `x` completely. -/
theorem bar_ilan_open_nonzero_zero_leak_bijection {α : Type} (F : Char2FieldInv α)
    (x : α) (hx : x ≠ F.zero) :
    (∀ r, F.mul (F.inv x) (F.mul x r) = r) ∧
    (∀ u, F.mul x (F.mul (F.inv x) u) = u) ∧
    (∀ r, r ≠ F.zero → F.mul x r ≠ F.zero) := by
  refine ⟨?_, ?_, ?_⟩
  · intro r
    rw [← F.mul_assoc, F.mul_comm (F.inv x) x, F.mul_inv_cancel x hx, one_mul F]
  · intro u
    rw [← F.mul_assoc, F.mul_inv_cancel x hx, one_mul F]
  · intro r hr hzero
    exact hr (no_zero_divisors F x r hx hzero)

-- ---------------------------------------------------------------------------
-- 5. Bar-Ilan–Beaver Zero-Input 1-Bit Leakage Boundary
-- ---------------------------------------------------------------------------

/-- Theorem 5: When `x = 0`, the opened product `x * r` is always `0` for every mask `r`,
    proving the exact 1-bit leakage boundary and why `mpc_inv_gf32` must abort fail-closed. -/
theorem bar_ilan_zero_input_forces_zero_open {α : Type} (F : Char2FieldInv α) (r : α) :
    F.mul F.zero r = F.zero :=
  zero_mul F r

-- ---------------------------------------------------------------------------
-- 6. Beaver Triple Sacrifice Malicious-Security Soundness
-- ---------------------------------------------------------------------------

/-- Public Beaver triple sacrifice value `σ = α·c + c' + ρ·b' + τ·a' + ρ·τ`. -/
def sacrificeVal {α : Type} (F : Char2FieldInv α) (αc c c' b' a' ρ τ : α) : α :=
  F.add (F.add (F.add (F.add (F.mul αc c) c') (F.mul ρ b')) (F.mul τ a')) (F.mul ρ τ)

/-- Theorem 6: With `ρ = α·a + a'`, `τ = b + b'`, and honest check triple `c' = a'·b'`,
    `sacrificeVal = α · (c + a·b)`. Therefore:
    - an honest primary triple (`c = a·b`) always produces `σ = 0`;
    - a corrupted primary triple (`c ≠ a·b`) is rejected (`σ ≠ 0`) for every nonzero `α`. -/
theorem beaver_sacrifice_detects_corrupted_triple {α : Type} (F : Char2FieldInv α)
    (αc a b c a' b' : α) :
    let c' := F.mul a' b'
    let ρ := F.add (F.mul αc a) a'
    let τ := F.add b b'
    let σ := sacrificeVal F αc c c' b' a' ρ τ
    σ = F.mul αc (F.add c (F.mul a b)) ∧
    (c = F.mul a b → σ = F.zero) ∧
    (αc ≠ F.zero → c ≠ F.mul a b → σ ≠ F.zero) := by
  intro c' ρ τ σ
  have hσ : σ = F.mul αc (F.add c (F.mul a b)) := by
    dsimp [σ, sacrificeVal]
    have hρb' : F.mul ρ b' = F.add (F.mul (F.mul αc a) b') (F.mul a' b') := by
      dsimp [ρ]; exact add_mul F _ _ _
    have hτa' : F.mul τ a' = F.add (F.mul b a') (F.mul b' a') := by
      dsimp [τ]; exact add_mul F _ _ _
    have hρτ : F.mul ρ τ =
        F.add (F.add (F.mul (F.mul αc a) b) (F.mul (F.mul αc a) b'))
              (F.add (F.mul a' b) (F.mul a' b')) := by
      dsimp [ρ, τ]
      rw [add_mul F, F.mul_add, F.mul_add]
    rw [hρb', hτa', hρτ]
    dsimp [c']
    rw [F.mul_comm b a', F.mul_comm b' a']
    -- Cancel (a'b' + a'b') inside the first 3 terms.
    have h1 : F.add (F.add (F.mul αc c) (F.mul a' b'))
                    (F.add (F.mul (F.mul αc a) b') (F.mul a' b')) =
              F.add (F.mul αc c) (F.mul (F.mul αc a) b') := by
      rw [F.add_comm (F.mul (F.mul αc a) b') (F.mul a' b')]
      rw [F.add_assoc (F.mul αc c) (F.mul a' b'), ← F.add_assoc (F.mul a' b') (F.mul a' b')]
      rw [F.add_self, zero_add F]
    rw [h1]
    -- Group terms pairwise: (a'b + a'b), (αab' + αab'), (a'b' + a'b'), leaving αc + αab.
    have h2 :
        F.add (F.add (F.mul αc c) (F.mul (F.mul αc a) b')) (F.mul a' b) =
        F.add (F.add (F.mul αc c) (F.mul a' b)) (F.mul (F.mul αc a) b') := by
      rw [F.add_assoc, F.add_comm (F.mul (F.mul αc a) b') (F.mul a' b), ← F.add_assoc]
    -- Rewrite directly using abbrev names for readability.
    let tC := F.mul αc c
    let tAB := F.mul (F.mul αc a) b
    let tAB' := F.mul (F.mul αc a) b'
    let tA'B := F.mul a' b
    let tA'B' := F.mul a' b'
    change F.add (F.add (F.add tC tAB') (F.add tA'B tA'B')) (F.add (F.add tAB tAB') (F.add tA'B tA'B')) =
           F.mul αc (F.add c (F.mul a b))
    rw [add_mid F (F.add tC tAB') (F.add tA'B tA'B') (F.add tAB tAB') (F.add tA'B tA'B')]
    rw [F.add_self (F.add tA'B tA'B'), F.add_zero]
    rw [F.add_comm tAB tAB', F.add_assoc tC tAB', ← F.add_assoc tAB' tAB' tAB]
    rw [F.add_self tAB', zero_add F]
    change F.add (F.mul αc c) (F.mul (F.mul αc a) b) = F.mul αc (F.add c (F.mul a b))
    rw [F.mul_assoc αc a b, ← F.mul_add]
  refine ⟨hσ, ?_, ?_⟩
  · intro heq
    rw [hσ, heq, F.add_self, F.mul_zero]
  · intro hα hne hz
    rw [hσ] at hz
    have hsum0 := no_zero_divisors F αc (F.add c (F.mul a b)) hα hz
    exact hne ((add_eq_zero_iff F c (F.mul a b)).mp hsum0)

-- ---------------------------------------------------------------------------
-- 7. Explicit Polynomial-Coefficient Degree Preservation (Shamir t-Privacy)
-- ---------------------------------------------------------------------------

/-- Evaluate ascending polynomial coefficients `[c_0, c_1, ..., c_d]` at `x`. -/
def evalPolyCoeffs {α : Type} (F : Char2FieldInv α) : List α → α → α
  | [], _ => F.zero
  | c :: rest, x => F.add c (F.mul x (evalPolyCoeffs F rest x))

/-- Pointwise addition of polynomial coefficient lists (preserves max length). -/
def polyAdd {α : Type} (F : Char2FieldInv α) : List α → List α → List α
  | [], q => q
  | p, [] => p
  | a :: ps, b :: qs => F.add a b :: polyAdd F ps qs

/-- Scale every coefficient by a scalar `s`. -/
def polyScale {α : Type} (F : Char2FieldInv α) (s : α) : List α → List α
  | [] => []
  | a :: ps => F.mul s a :: polyScale F s ps

/-- Multiply polynomial by linear factor `(1 + x · a)`. -/
def polyMulLinear {α : Type} (F : Char2FieldInv α) (a : α) (p : List α) : List α :=
  polyAdd F p (F.zero :: polyScale F a p)

/-- Coefficient representation of `∏_{xj ∈ xs} (1 + x · xj⁻¹)`. -/
def vanishPolyCoeffs {α : Type} (F : Char2FieldInv α) : List α → List α
  | [] => [F.one]
  | xj :: rest => polyMulLinear F (F.inv xj) (vanishPolyCoeffs F rest)

private theorem polyAdd_len_le {α : Type} (F : Char2FieldInv α) (p q : List α) :
    (polyAdd F p q).length ≤ Nat.max p.length q.length := by
  induction p generalizing q with
  | nil => simp [polyAdd]
  | cons a ps ih =>
    cases q with
    | nil => simp [polyAdd]
    | cons b qs =>
      simp only [polyAdd, List.length_cons]
      have h := ih qs
      simp only [Nat.max_def] at h ⊢
      split at h <;> split <;> omega

private theorem polyScale_len {α : Type} (F : Char2FieldInv α) (s : α) (p : List α) :
    (polyScale F s p).length = p.length := by
  induction p with
  | nil => rfl
  | cons a ps ih => simp [polyScale, ih]

private theorem vanishPolyCoeffs_len_le {α : Type} (F : Char2FieldInv α) (xs : List α) :
    (vanishPolyCoeffs F xs).length ≤ xs.length + 1 := by
  induction xs with
  | nil => simp [vanishPolyCoeffs]
  | cons xj rest ih =>
    simp only [vanishPolyCoeffs, polyMulLinear, List.length_cons]
    have h1 := polyAdd_len_le F (vanishPolyCoeffs F rest) (F.zero :: polyScale F (F.inv xj) (vanishPolyCoeffs F rest))
    simp only [List.length_cons, polyScale_len, Nat.max_def] at h1
    split at h1 <;> omega

private theorem evalPolyCoeffs_polyAdd {α : Type} (F : Char2FieldInv α) (p q : List α) (x : α) :
    evalPolyCoeffs F (polyAdd F p q) x = F.add (evalPolyCoeffs F p x) (evalPolyCoeffs F q x) := by
  induction p generalizing q with
  | nil => simp [polyAdd, evalPolyCoeffs, zero_add F]
  | cons a ps ih =>
    cases q with
    | nil => simp [polyAdd, evalPolyCoeffs, F.add_zero]
    | cons b qs =>
      simp only [polyAdd, evalPolyCoeffs, ih qs, F.mul_add]
      rw [add_mid F]

private theorem evalPolyCoeffs_polyScale {α : Type} (F : Char2FieldInv α) (s : α) (p : List α) (x : α) :
    evalPolyCoeffs F (polyScale F s p) x = F.mul s (evalPolyCoeffs F p x) := by
  induction p with
  | nil => simp [polyScale, evalPolyCoeffs, F.mul_zero]
  | cons a ps ih =>
    simp only [polyScale, evalPolyCoeffs, ih, F.mul_add]
    rw [← F.mul_assoc x s, F.mul_comm x s, F.mul_assoc s x]

private theorem evalPolyCoeffs_vanish {α : Type} (F : Char2FieldInv α) (xs : List α) (x : α) :
    evalPolyCoeffs F (vanishPolyCoeffs F xs) x = vanishPoly F xs x := by
  induction xs with
  | nil => simp [vanishPolyCoeffs, vanishPoly, evalPolyCoeffs, F.mul_zero, F.add_zero]
  | cons xj rest ih =>
    simp only [vanishPolyCoeffs, polyMulLinear, vanishPoly]
    rw [evalPolyCoeffs_polyAdd F]
    simp only [evalPolyCoeffs, zero_add F, evalPolyCoeffs_polyScale F, ih]
    rw [F.mul_comm (F.add F.one (F.mul x (F.inv xj))) (vanishPoly F rest x)]
    rw [F.mul_add, F.mul_one, ← F.mul_assoc x (F.inv xj), F.mul_comm (vanishPoly F rest x)]

/-- Theorem 7: Explicit polynomial-coefficient Shamir `t`-privacy: shifting a degree-`<= t`
    coefficient list `P` (length `<= xs.length + 1`) by `Δ = (s2 + s1) · ∏(1 + x · xj⁻¹)`
    strictly preserves the degree bound `(polyAdd P Δ).length ≤ xs.length + 1`, moves the
    constant term from `s1` to `s2`, and leaves every adversary evaluation unchanged. -/
theorem shamir_t_privacy_poly_degree_preserved {α : Type} (F : Char2FieldInv α)
    (xs : List α) (hnz : ∀ y ∈ xs, y ≠ F.zero) (P : List α) (hdeg : P.length ≤ xs.length + 1)
    (s1 s2 : α) (hP0 : evalPolyCoeffs F P F.zero = s1) :
    let Δ := polyScale F (F.add s2 s1) (vanishPolyCoeffs F xs)
    let P' := polyAdd F P Δ
    P'.length ≤ xs.length + 1 ∧
    evalPolyCoeffs F P' F.zero = s2 ∧
    (∀ xj ∈ xs, evalPolyCoeffs F P' xj = evalPolyCoeffs F P xj) := by
  intro Δ P'
  refine ⟨?_, ?_, ?_⟩
  · have hadd := polyAdd_len_le F P Δ
    have hΔ : Δ.length ≤ xs.length + 1 := by
      dsimp [Δ]; rw [polyScale_len]; exact vanishPolyCoeffs_len_le F xs
    dsimp [P']
    simp only [Nat.max_def] at hadd
    split at hadd <;> omega
  · dsimp [P', Δ]
    rw [evalPolyCoeffs_polyAdd F, evalPolyCoeffs_polyScale F, evalPolyCoeffs_vanish F]
    rw [hP0, vanishPoly_at_zero F, F.mul_one, F.add_comm s2 s1, ← F.add_assoc, F.add_self, zero_add F]
  · intro xj hmem
    dsimp [P', Δ]
    rw [evalPolyCoeffs_polyAdd F, evalPolyCoeffs_polyScale F, evalPolyCoeffs_vanish F]
    rw [vanishPoly_at_mem F xs xj hmem hnz, F.mul_zero, F.add_zero]

-- ---------------------------------------------------------------------------
-- 9. Winternitz Checksum Forgery Impossibility (`WOTS-SPN7`)
-- ---------------------------------------------------------------------------

/-- Winternitz checksum `∑ (top - d_i)` for digit list `d` with max digit `top = W - 1`. -/
def wotsChecksum (top : Nat) : List Nat → Nat
  | [] => 0
  | d :: rest => (top - d) + wotsChecksum top rest

/-- Pointwise non-decreasing relation modeling hash-chain forward-only advancement. -/
def DigitsAdv : List Nat → List Nat → Prop
  | [], [] => True
  | a :: as, b :: bs => a ≤ b ∧ DigitsAdv as bs
  | _, _ => False

/-- Theorem 9: Because hash chains are one-way (`d1[i] ≤ d2[i]`), if two bounded digit vectors
    share the same Winternitz checksum `∑ (top - d_i)`, they must be identical (`d1 = d2`).
    A forger holding `sig(m1)` cannot strictly advance any chain to sign any `m2 ≠ m1`. -/
theorem wots_checksum_forbids_strict_advance (top : Nat) (d1 d2 : List Nat)
    (hadv : DigitsAdv d1 d2)
    (hb1 : ∀ d ∈ d1, d ≤ top)
    (hb2 : ∀ d ∈ d2, d ≤ top)
    (hcsum : wotsChecksum top d1 = wotsChecksum top d2) :
    d1 = d2 := by
  induction d1 generalizing d2 with
  | nil =>
    cases d2 with
    | nil => rfl
    | cons _ _ => exact False.elim hadv
  | cons a as ih =>
    cases d2 with
    | nil => exact False.elim hadv
    | cons b bs =>
      obtain ⟨hab, hrest⟩ := hadv
      have ha : a ≤ top := hb1 a (List.mem_cons_self ..)
      have hb : b ≤ top := hb2 b (List.mem_cons_self ..)
      have hsub_le : ∀ xs ys, DigitsAdv xs ys → (∀ d ∈ xs, d ≤ top) → (∀ d ∈ ys, d ≤ top) →
          wotsChecksum top ys ≤ wotsChecksum top xs := by
        intro xs ys ha' h1 h2
        induction xs generalizing ys with
        | nil => cases ys with | nil => exact Nat.le_refl 0 | cons _ _ => exact False.elim ha'
        | cons x xss ihx =>
          cases ys with
          | nil => exact False.elim ha'
          | cons y yss =>
            obtain ⟨hxy, hrr⟩ := ha'
            have hx' := h1 x (List.mem_cons_self ..)
            have hy' := h2 y (List.mem_cons_self ..)
            have iht := ihx yss hrr (fun d hd => h1 d (List.mem_cons_of_mem x hd))
                                    (fun d hd => h2 d (List.mem_cons_of_mem y hd))
            simp only [wotsChecksum]
            omega
      have htail_le := hsub_le as bs hrest
        (fun d hd => hb1 d (List.mem_cons_of_mem a hd))
        (fun d hd => hb2 d (List.mem_cons_of_mem b hd))
      simp only [wotsChecksum] at hcsum
      have heq_ab : a = b := by omega
      have hcsum_tail : wotsChecksum top as = wotsChecksum top bs := by omega
      have heq_tail : as = bs := ih bs hrest
        (fun d hd => hb1 d (List.mem_cons_of_mem a hd))
        (fun d hd => hb2 d (List.mem_cons_of_mem b hd))
        hcsum_tail
      rw [heq_ab, heq_tail]

-- ---------------------------------------------------------------------------
-- 10. Masked ZODA-VSS Resharing Zero-Leak Bijection
-- ---------------------------------------------------------------------------

/-- Theorem 10: For any coin challenge `γ`, any two secrets `s1, s2`, and any mask `r`,
    there exists a **unique** mask `r' = r + γ·(s1 + s2)` producing the exact same public
    masked opening `γ·s2 + r' = γ·s1 + r`. Thus opening `γ·s_i + r_i` during resharing
    reveals **0 bits** of the secret share `s_i`. -/
theorem masked_reshare_zero_leak_bijection {α : Type} (F : Char2FieldInv α)
    (γ s1 s2 r : α) :
    ∃ r' : α,
      F.add (F.mul γ s2) r' = F.add (F.mul γ s1) r ∧
      (∀ r'', F.add (F.mul γ s2) r'' = F.add (F.mul γ s1) r → r'' = r') := by
  refine ⟨F.add (F.mul γ (F.add s1 s2)) r, ?_, ?_⟩
  · rw [F.mul_add]
    rw [← F.add_assoc (F.mul γ s2) (F.add (F.mul γ s1) (F.mul γ s2)) r]
    rw [F.add_comm (F.mul γ s1) (F.mul γ s2)]
    rw [← F.add_assoc (F.mul γ s2) (F.mul γ s2) (F.mul γ s1)]
    rw [F.add_self, zero_add F]
  · intro r' hr'
    have h1 : F.add (F.mul γ s2) (F.add (F.mul γ s2) r') =
        F.add (F.mul γ s2) (F.add (F.mul γ s1) r) := by
      rw [hr']
    rw [← F.add_assoc, F.add_self, zero_add F] at h1
    rw [h1, F.mul_add, F.add_comm (F.mul γ s1) (F.mul γ s2), F.add_assoc]

-- ---------------------------------------------------------------------------
-- 11. `SPN7` Bijection on `GF(2^32)`
-- ---------------------------------------------------------------------------

/-- Theorem 11: `gcd(7, 2^32 - 1) = 1` with explicit multiplicative inverse
    `d = 1227133513` (`7 · d ≡ 1 (mod 2^32 - 1)`), proving `x ↦ x^7` is a permutation
    (bijection) on `GF(2^32)`. -/
theorem spn7_bijection_gcd_gf32 :
    Nat.gcd 7 (2 ^ 32 - 1) = 1 ∧ (7 * 1227133513) % (2 ^ 32 - 1) = 1 := by
  decide

-- ---------------------------------------------------------------------------
-- 12. One-Time `WOTS-SPN7` Burn-Before-Open Consumption Guard
-- ---------------------------------------------------------------------------

/-- Key lifecycle state for `MpcWotsOneTimeKey`. -/
structure WotsKeyState where
  consumed : Bool
deriving DecidableEq

/-- Transition modeling `mpc_wots_sign`: rejects any already-consumed key (`none`);
    otherwise ALWAYS burns `consumed := true` before opening (even when `openOk = false`). -/
def wotsSignAttempt (st : WotsKeyState) (openOk : Bool) : WotsKeyState × Bool :=
  if st.consumed then
    (st, false)
  else
    ({ consumed := true }, openOk)

/-- Theorem 12: Once `wotsSignAttempt` runs on a fresh key (whether opening succeeds or
    aborts), the resulting state is permanently `consumed = true`, and EVERY subsequent
    `wotsSignAttempt` fails closed without opening any shares. -/
theorem wots_onetime_watermark_forbids_reuse (st : WotsKeyState) (ok1 ok2 : Bool) :
    let (st1, _) := wotsSignAttempt st ok1
    st1.consumed = true ∧ (wotsSignAttempt st1 ok2).2 = false := by
  cases st with
  | mk c =>
    cases c <;> simp [wotsSignAttempt]

-- ---------------------------------------------------------------------------
-- 13. Full 256-Bit `WOTS-SPN7` Checksum Fit Bound
-- ---------------------------------------------------------------------------

private theorem wotsChecksum_upper (top : Nat) (ds : List Nat) (hb : ∀ d ∈ ds, d ≤ top) :
    wotsChecksum top ds ≤ ds.length * top := by
  induction ds with
  | nil => simp [wotsChecksum]
  | cons d rest ih =>
    have hd : d ≤ top := hb d (List.mem_cons_self ..)
    have hrest := ih (fun x hx => hb x (List.mem_cons_of_mem d hx))
    simp only [wotsChecksum, List.length_cons, Nat.add_mul, Nat.one_mul]
    omega

/-- Theorem 13: For a full 256-bit digest (`64` nibbles in `0..15`), the Winternitz
    checksum `∑ (15 - d_i)` is bounded by `960 < 4096 = 16^3`, so 3 checksum nibbles
    never overflow. -/
theorem wots_256bit_checksum_bound (ds : List Nat)
    (hlen : ds.length = 64)
    (hb : ∀ d ∈ ds, d ≤ 15) :
    wotsChecksum 15 ds ≤ 960 ∧ 960 < 16 ^ 3 := by
  constructor
  · have h := wotsChecksum_upper 15 ds hb
    rw [hlen] at h
    exact h
  · decide

end PenumbraV2.SecretSharingPrivacy
