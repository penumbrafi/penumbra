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

end PenumbraV2.SecretSharingPrivacy
