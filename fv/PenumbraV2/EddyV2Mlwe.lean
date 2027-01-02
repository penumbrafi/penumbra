namespace PenumbraV2.EddyV2Mlwe

/-- Power-of-two ciphertext modulus `q = 2^64` matching `crates/pq/pq-pool/src/eddy_v2.rs`. -/
def qMod : Nat := 2 ^ 64

/-- Integer form of `q = 2^64` for signed modular arithmetic over `Z_q`. -/
def qModInt : Int := (qMod : Int)

/-- Fixed-width little-endian serialization size in bytes:
    `c1: Vec<[u8; 8]>` of length `d` plus `c2: [u8; 8]`. -/
def ciphertextBytes (d : Nat) : Nat := d * 8 + 8

/-- Ciphertext byte length parameterized by module dimension `d` and committee size `n`. -/
def ciphertextBytesForCommittee (d _n : Nat) : Nat := ciphertextBytes d

theorem qMod_pos : 0 < qMod := by
  decide

/-- Exact serialized ciphertext byte size formula. -/
theorem ciphertext_size_eq (d n : Nat) :
    ciphertextBytesForCommittee d n = d * 8 + 8 := by
  rfl

/-- Ciphertext size is strictly independent of committee size `n`. -/
theorem ciphertext_size_independent_of_n (d n1 n2 : Nat) :
    ciphertextBytesForCommittee d n1 = ciphertextBytesForCommittee d n2 := by
  rfl

/-! ## Vector arithmetic over `Z_q` -/

/-- Componentwise addition of integer vectors (truncated to the shorter prefix). -/
def vecAddInt : List Int → List Int → List Int
  | a :: as, b :: bs => (a + b) :: vecAddInt as bs
  | _, _ => []

/-- Componentwise addition modulo `q`. -/
def vecAddModInt (q : Int) (a b : List Int) : List Int :=
  (vecAddInt a b).map (· % q)

/-- Integer inner product `<a, b>`. -/
def dotInt : List Int → List Int → Int
  | a :: as, b :: bs => a * b + dotInt as bs
  | _, _ => 0

/-- Componentwise addition of `Nat` vectors. -/
def vecAddNat : List Nat → List Nat → List Nat
  | a :: as, b :: bs => (a + b) :: vecAddNat as bs
  | _, _ => []

/-- `Nat` inner product `<a, b>`. -/
def dotNat : List Nat → List Nat → Nat
  | a :: as, b :: bs => a * b + dotNat as bs
  | _, _ => 0

/-- `Nat` modular subtraction `(a - b) mod q`. -/
def subModNat (q a b : Nat) : Nat :=
  (a + q - b % q) % q

/-- Sum of a list of integers. -/
def listSumInt : List Int → Int
  | [] => 0
  | x :: xs => x + listSumInt xs

private theorem dotInt_replicate_zero (c : List Int) (d : Nat) :
    dotInt c (List.replicate d 0) = 0 := by
  induction c generalizing d with
  | nil => rfl
  | cons x xs ih =>
    cases d with
    | zero => rfl
    | succ d' =>
      simp only [List.replicate_succ, dotInt, Int.mul_zero, Int.zero_add, ih]

private theorem dotNat_vecAddNat (a b s : List Nat) (hlen : a.length = b.length) :
    dotNat (vecAddNat a b) s = dotNat a s + dotNat b s := by
  induction a generalizing b s with
  | nil =>
    cases b with
    | nil => simp [vecAddNat, dotNat]
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases b with
    | nil => simp at hlen
    | cons y ys =>
      have hlen' : xs.length = ys.length := Nat.succ.inj hlen
      cases s with
      | nil => simp [vecAddNat, dotNat]
      | cons z zs =>
        simp only [vecAddNat, dotNat, Nat.add_mul, ih ys zs hlen']
        omega

private theorem dotInt_vecAddInt_left (a b s : List Int) (hlen : a.length = b.length) :
    dotInt (vecAddInt a b) s = dotInt a s + dotInt b s := by
  induction a generalizing b s with
  | nil =>
    cases b with
    | nil => simp [vecAddInt, dotInt]
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases b with
    | nil => simp at hlen
    | cons y ys =>
      have hlen' : xs.length = ys.length := Nat.succ.inj hlen
      cases s with
      | nil => simp [vecAddInt, dotInt]
      | cons z zs =>
        simp only [vecAddInt, dotInt, Int.add_mul, ih ys zs hlen']
        omega

private theorem dotInt_vecAddInt_right (c a b : List Int)
    (hca : c.length = a.length) (hab : a.length = b.length) :
    dotInt c (vecAddInt a b) = dotInt c a + dotInt c b := by
  induction c generalizing a b with
  | nil =>
    simp [dotInt]
  | cons x xs ih =>
    cases a with
    | nil => simp at hca
    | cons y ys =>
      cases b with
      | nil => simp at hab
      | cons z zs =>
        have hca' : xs.length = ys.length := Nat.succ.inj hca
        have hab' : ys.length = zs.length := Nat.succ.inj hab
        simp only [vecAddInt, dotInt, Int.mul_add, ih ys zs hca' hab']
        omega

private theorem dotInt_vecAddModInt_emod (q : Int) (a b s : List Int)
    (hlen : a.length = b.length) :
    dotInt (vecAddModInt q a b) s % q = (dotInt a s + dotInt b s) % q := by
  induction a generalizing b s with
  | nil =>
    cases b with
    | nil => simp [vecAddModInt, vecAddInt, dotInt]
    | cons _ _ => simp at hlen
  | cons x xs ih =>
    cases b with
    | nil => simp at hlen
    | cons y ys =>
      have hlen' : xs.length = ys.length := Nat.succ.inj hlen
      cases s with
      | nil => simp [vecAddModInt, vecAddInt, dotInt]
      | cons z zs =>
        have hIH := ih ys zs hlen'
        simp only [vecAddModInt, vecAddInt, List.map_cons, dotInt]
        have h1 : (((x + y) % q) * z + dotInt ((vecAddInt xs ys).map (· % q)) zs) % q =
            ((((x + y) % q) * z) % q + dotInt (vecAddModInt q xs ys) zs % q) % q := by
          simp only [vecAddModInt]
          exact Int.add_emod _ _ q
        rw [h1, hIH]
        have hmul : (((x + y) % q) * z) % q = ((x + y) * z) % q := by
          rw [Int.mul_emod, Int.emod_emod, ← Int.mul_emod]
        rw [hmul, ← Int.add_emod]
        congr 1
        rw [Int.add_mul]
        omega

private theorem vecAddInt_length (a b : List Int) (hlen : a.length = b.length) :
    (vecAddInt a b).length = a.length := by
  induction a generalizing b with
  | nil => simp [vecAddInt]
  | cons x xs ih =>
    cases b with
    | nil => simp at hlen
    | cons y ys =>
      simp only [vecAddInt, List.length_cons, ih ys (Nat.succ.inj hlen)]

/-! ## Ciphertext, linear decryption, and additive homomorphism -/

/-- Additive MLWE ciphertext `(c1, c2)` over `Z_q`. -/
structure Ciphertext where
  c1 : List Int
  c2 : Int

/-- Componentwise ciphertext aggregation modulo `q`. -/
def Ciphertext.add (q : Int) (a b : Ciphertext) : Ciphertext :=
  { c1 := vecAddModInt q a.c1 b.c1
    c2 := (a.c2 + b.c2) % q }

/-- Vector-level linear decryption `c2 - <c1, s> mod q`. -/
def rawDecryptVec (q : Int) (ct : Ciphertext) (s : List Int) : Int :=
  (ct.c2 - dotInt ct.c1 s) % q

/-- Scalar plaintext-plus-noise decryption representation in `Nat`. -/
def rawDecrypt (q delta v e : Nat) : Nat :=
  (delta * v + e) % q

/-- Scalar plaintext-plus-noise decryption representation in `Int`. -/
def rawDecryptInt (q delta v e : Int) : Int :=
  (delta * v + e) % q

/-- Exact `Nat` linear-combination identity for additive ciphertexts (no modular wrap). -/
theorem aggregate_homomorphic_exact (delta v1 v2 e1 e2 : Nat) :
    (delta * v1 + e1) + (delta * v2 + e2) = delta * (v1 + v2) + (e1 + e2) := by
  rw [Nat.mul_add]
  omega

/-- Exact `Nat` vector linear-combination identity `c2a + c2b - <c1a + c1b, s>`. -/
theorem aggregate_linear_nat (c1a c1b s : List Nat) (c2a c2b : Nat)
    (hlen : c1a.length = c1b.length)
    (ha : dotNat c1a s ≤ c2a) (hb : dotNat c1b s ≤ c2b) :
    (c2a + c2b) - dotNat (vecAddNat c1a c1b) s = (c2a - dotNat c1a s) + (c2b - dotNat c1b s) := by
  rw [dotNat_vecAddNat c1a c1b s hlen]
  omega

/-- Modular `Nat` additive homomorphism for `(delta * v + e) mod qMod`. -/
theorem aggregate_homomorphic (delta v1 v2 e1 e2 : Nat) :
    (rawDecrypt qMod delta v1 e1 + rawDecrypt qMod delta v2 e2) % qMod =
      rawDecrypt qMod delta (v1 + v2) (e1 + e2) := by
  unfold rawDecrypt
  rw [← Nat.add_mod]
  congr 1
  exact aggregate_homomorphic_exact delta v1 v2 e1 e2

/-- Modular `Int` additive homomorphism for signed noises `e1, e2` modulo `qMod`. -/
theorem aggregate_homomorphic_int (delta v1 v2 e1 e2 : Int) :
    (rawDecryptInt qModInt delta v1 e1 + rawDecryptInt qModInt delta v2 e2) % qModInt =
      rawDecryptInt qModInt delta (v1 + v2) (e1 + e2) := by
  unfold rawDecryptInt
  rw [← Int.add_emod]
  congr 1
  rw [Int.mul_add]
  omega

/-- Decrypting the componentwise sum of two ciphertexts over `Z_q` equals the sum of their
    individual decryptions modulo `q`. -/
theorem aggregate_decrypt_eq_sum_decrypt
    (q : Int) (a b : Ciphertext) (s : List Int)
    (hlen : a.c1.length = b.c1.length) :
    rawDecryptVec q (Ciphertext.add q a b) s =
      (rawDecryptVec q a s + rawDecryptVec q b s) % q := by
  unfold rawDecryptVec Ciphertext.add
  dsimp only
  have hL : ((a.c2 + b.c2) % q - dotInt (vecAddModInt q a.c1 b.c1) s) % q =
      (((a.c2 + b.c2) % q) % q - dotInt (vecAddModInt q a.c1 b.c1) s % q) % q :=
    Int.sub_emod _ _ q
  rw [hL, Int.emod_emod, dotInt_vecAddModInt_emod q a.c1 b.c1 s hlen, ← Int.sub_emod]
  have hR : ((a.c2 - dotInt a.c1 s) % q + (b.c2 - dotInt b.c1 s) % q) % q =
      ((a.c2 - dotInt a.c1 s) + (b.c2 - dotInt b.c1 s)) % q :=
    (Int.add_emod _ _ q).symm
  rw [hR]
  congr 1
  omega

/-- Specialization of `aggregate_decrypt_eq_sum_decrypt` to `qMod = 2^64`. -/
theorem aggregate_decrypt_eq_sum_decrypt_qMod
    (a b : Ciphertext) (s : List Int) (hlen : a.c1.length = b.c1.length) :
    rawDecryptVec qModInt (Ciphertext.add qModInt a b) s =
      (rawDecryptVec qModInt a s + rawDecryptVec qModInt b s) % qModInt :=
  aggregate_decrypt_eq_sum_decrypt qModInt a b s hlen

/-- Algebraic MLWE decryption correctness: when `c1 = rA + e1`, `c2 = <r, b> + e2 + delta*v`,
    and `b = As + e_pk` so that `<r, b> - <rA, s> = <r, e_pk>`, linear decryption recovers
    `delta * v + (<r, e_pk> + e2 - <e1, s>) (mod q)`. -/
theorem mlwe_decrypt_noisy_plaintext
    (q delta v e2 : Int) (rA e1 r ePk s : List Int) (rb : Int)
    (hlen : rA.length = e1.length)
    (hpk : rb - dotInt rA s = dotInt r ePk) :
    rawDecryptVec q { c1 := vecAddInt rA e1, c2 := rb + e2 + delta * v } s =
      (delta * v + (dotInt r ePk + e2 - dotInt e1 s)) % q := by
  unfold rawDecryptVec
  dsimp only
  rw [dotInt_vecAddInt_left rA e1 s hlen]
  congr 1
  omega

/-- Combining two valid MLWE ciphertexts yields the sum of plaintexts plus the sum of noises
    modulo `qMod`. -/
theorem mlwe_aggregate_plaintext_and_noise
    (delta v1 v2 n1 n2 : Int) (ct1 ct2 : Ciphertext) (s : List Int)
    (hlen : ct1.c1.length = ct2.c1.length)
    (h1 : rawDecryptVec qModInt ct1 s = rawDecryptInt qModInt delta v1 n1)
    (h2 : rawDecryptVec qModInt ct2 s = rawDecryptInt qModInt delta v2 n2) :
    rawDecryptVec qModInt (Ciphertext.add qModInt ct1 ct2) s =
      rawDecryptInt qModInt delta (v1 + v2) (n1 + n2) := by
  rw [aggregate_decrypt_eq_sum_decrypt_qMod ct1 ct2 s hlen, h1, h2]
  exact aggregate_homomorphic_int delta v1 v2 n1 n2

/-! ## Rounding decryption and noise bounds -/

/-- Exact rounding decryption for unsigned noise `e < delta / 2`. -/
theorem round_decrypt_exact
    (delta v e : Nat) (hDelta : 0 < delta) (hNoise : e < delta / 2) :
    (delta * v + e + delta / 2) / delta = v := by
  have hBound : e + delta / 2 < delta := by omega
  have hEq : delta * v + e + delta / 2 = delta * v + (e + delta / 2) := by omega
  rw [hEq, Nat.add_comm, Nat.add_mul_div_left _ _ hDelta, Nat.div_eq_of_lt hBound, Nat.zero_add]

/-- Shifted rounding decryption matching Rust's `x.wrapping_add(delta / 2) / delta`
    for shifted noise `eShifted = e + delta / 2 < delta`. -/
theorem round_decrypt_exact_shifted
    (delta v eShifted : Nat) (hDelta : 0 < delta) (hBound : eShifted < delta) :
    (delta * v + eShifted) / delta = v := by
  rw [Nat.add_comm, Nat.add_mul_div_left _ _ hDelta, Nat.div_eq_of_lt hBound, Nat.zero_add]

/-- Signed-noise rounding decryption covering the full interval `e ∈ [-⌊Δ/2⌋, ⌈Δ/2⌉)`. -/
theorem round_decrypt_exact_signed
    (delta v : Nat) (e : Int) (hDelta : 0 < delta)
    (hLo : -(delta / 2 : Int) ≤ e) (hHi : e < (delta - delta / 2 : Int)) :
    ((delta * v : Int) + e + (delta / 2 : Int)) / (delta : Int) = (v : Int) := by
  have hShiftNN : 0 ≤ e + (delta / 2 : Int) := by omega
  have hShiftLt : e + (delta / 2 : Int) < (delta : Int) := by omega
  let eShifted : Nat := (e + (delta / 2 : Int)).toNat
  have heq : e + (delta / 2 : Int) = (eShifted : Int) := by omega
  have hBound : eShifted < delta := by omega
  have hSum : (delta * v : Int) + e + (delta / 2 : Int) = ((delta * v + eShifted : Nat) : Int) := by
    omega
  rw [hSum]
  exact_mod_cast round_decrypt_exact_shifted delta v eShifted hDelta hBound

/-- End-to-end exact decoding from `rawDecrypt` when the noisy encoding does not wrap `qMod`. -/
theorem round_decrypt_from_raw
    (delta v e : Nat) (hDelta : 0 < delta) (hNoise : e < delta / 2)
    (hNoWrap : delta * v + e < qMod) :
    (rawDecrypt qMod delta v e + delta / 2) / delta = v := by
  unfold rawDecrypt
  rw [Nat.mod_eq_of_lt hNoWrap]
  exact round_decrypt_exact delta v e hDelta hNoise

/-- Sufficient noise margin lemma: `totalNoiseBound < delta / 2` implies `2 * totalNoiseBound < delta`. -/
theorem total_noise_bound
    (delta totalNoiseBound : Nat) (hBound : totalNoiseBound < delta / 2) :
    2 * totalNoiseBound < delta := by
  omega

/-! ## Threshold additive secret-share decryption -/

/-- One committee member's additive secret-key share and smudging noise term. -/
structure DecShare where
  secret : List Int
  smudge : Int

/-- Partial decryption share `w_j = (<c1, s_j> + smudge_j) mod q`. -/
def partialDecrypt (q : Int) (c1 : List Int) (sh : DecShare) : Int :=
  (dotInt c1 sh.secret + sh.smudge) % q

/-- Sum of committee secret-key share vectors of dimension `d`. -/
def sumSecrets (d : Nat) : List DecShare → List Int
  | [] => List.replicate d 0
  | sh :: rest => vecAddInt sh.secret (sumSecrets d rest)

/-- Sum of committee smudging noise terms. -/
def sumSmudges : List DecShare → Int
  | [] => 0
  | sh :: rest => sh.smudge + sumSmudges rest

/-- Aggregate partial decryption shares modulo `q`. -/
def combineShares (q : Int) (c1 : List Int) (shares : List DecShare) : Int :=
  listSumInt (shares.map (partialDecrypt q c1)) % q

private theorem sumSecrets_length (d : Nat) (shares : List DecShare)
    (hLen : ∀ sh ∈ shares, sh.secret.length = d) :
    (sumSecrets d shares).length = d := by
  induction shares with
  | nil => simp [sumSecrets]
  | cons sh rest ih =>
    have hsh : sh.secret.length = d := hLen sh (List.mem_cons_self ..)
    have hrest : ∀ s ∈ rest, s.secret.length = d := fun s hs => hLen s (List.mem_cons_of_mem sh hs)
    simp only [sumSecrets]
    rw [vecAddInt_length sh.secret (sumSecrets d rest) (by rw [hsh, ih hrest]), hsh]

/-- Threshold additive share combination exactness: summing partial decryptions
    `w_j = (<c1, s_j> + smudge_j) mod q` equals `(<c1, Σ s_j> + Σ smudge_j) mod q`. -/
theorem threshold_additive_shares_exact
    (q : Int) (d : Nat) (c1 : List Int) (shares : List DecShare)
    (hLen : ∀ sh ∈ shares, sh.secret.length = d)
    (hc1 : c1.length = d) :
    combineShares q c1 shares =
      (dotInt c1 (sumSecrets d shares) + sumSmudges shares) % q := by
  induction shares with
  | nil =>
    simp [combineShares, listSumInt, sumSecrets, sumSmudges, dotInt_replicate_zero]
  | cons sh rest ih =>
    have hsh : sh.secret.length = d := hLen sh (List.mem_cons_self ..)
    have hrest : ∀ s ∈ rest, s.secret.length = d := fun s hs => hLen s (List.mem_cons_of_mem sh hs)
    have hIH := ih hrest
    unfold combineShares at hIH ⊢
    simp only [List.map_cons, listSumInt, partialDecrypt, sumSecrets, sumSmudges]
    rw [Int.add_emod, Int.emod_emod, hIH, ← Int.add_emod]
    rw [dotInt_vecAddInt_right c1 sh.secret (sumSecrets d rest)
          (by rw [hc1, hsh])
          (by rw [hsh, sumSecrets_length d rest hrest])]
    congr 1
    omega

/-- Specialization of `threshold_additive_shares_exact` to `qMod = 2^64`. -/
theorem threshold_additive_shares_exact_qMod
    (d : Nat) (c1 : List Int) (shares : List DecShare)
    (hLen : ∀ sh ∈ shares, sh.secret.length = d)
    (hc1 : c1.length = d) :
    combineShares qModInt c1 shares =
      (dotInt c1 (sumSecrets d shares) + sumSmudges shares) % qModInt :=
  threshold_additive_shares_exact qModInt d c1 shares hLen hc1

/-- Subtracting combined threshold partial decryptions from `c2` recovers
    `rawDecryptVec q ct (Σ s_j) - Σ smudge_j (mod q)`. -/
theorem threshold_decrypt_with_smudge
    (q : Int) (d : Nat) (ct : Ciphertext) (shares : List DecShare)
    (hLen : ∀ sh ∈ shares, sh.secret.length = d)
    (hc1 : ct.c1.length = d) :
    (ct.c2 - combineShares q ct.c1 shares) % q =
      (rawDecryptVec q ct (sumSecrets d shares) - sumSmudges shares) % q := by
  rw [threshold_additive_shares_exact q d ct.c1 shares hLen hc1]
  unfold rawDecryptVec
  rw [Int.sub_emod, Int.emod_emod, ← Int.sub_emod]
  symm
  rw [Int.sub_emod, Int.emod_emod, ← Int.sub_emod]
  congr 1
  omega

end PenumbraV2.EddyV2Mlwe
