# ZODA-VSS MPC, Threshold Privacy & Formal Verification

Classical threshold Schnorr signatures (FROST) collapse any `t`-of-`n` quorum to
one 64-byte signature indistinguishable from a single-user key. Replacing FROST
with post-quantum signatures introduces two distinct privacy leaks unless the
authorization mechanism is designed specifically to prevent them:

1. **Leak #1 — Signer Identity & Excess Responders:** Publishing raw partial
   signatures (or a variable-size proof trace) leaks *which* operators signed
   and *how many* responded beyond the threshold `t`.
2. **Leak #2 — Threshold Vault vs. Single-Key User:** Even with a polylog STARK
   proof hiding signer identities, if a `67`-of-`100` vault produces a larger
   circuit/proof than a `1`-of-`1` user spend, proof size alone distinguishes
   threshold vaults from single-key users.

This document specifies the minimal UC-hardened algebraic kernel in
`crates/pq/consensus-simplex/src/zoda_mpc.rs`, the custody coordinator behavior
in `crates/bin/pd/src/custody_daemon.rs`, dynamic epoch-boundary validator
admission, and their pure Lean 4 proofs in `fv/PenumbraV2/JoinAndMpc.lean` and
`fv/PenumbraV2/SecretSharingPrivacy.lean`.

> **Implementation & Audit Scope:** `zoda_mpc.rs` is an algebraic/protocol
> kernel operating on share slices; it has **not** yet undergone an external
> cryptographic audit, and multi-host asynchronous RPC round orchestration across
> independent `pd custody-node` daemons is tracked separately. Likewise,
> `DriverCmd::ApplyEpochValidatorSet` currently applies epoch-delayed voting
> power updates to the existing peer set (full dynamic mesh hot-add/remove is
> follow-up).

---

## 1. ZODA-VSS `GF(2^32)` Threshold MPC (`zoda_mpc.rs`)

### 1.1 Honest-Supermajority Parameters

`ZodaMpcConfig` enforces:

$$t \ge 1 \qquad \text{and} \qquad n \ge 3t + 1$$

matching Simplex BFT's exact `< 1/3` Byzantine trust model.

- Degree-`t` polynomial reconstruction threshold: $k = t + 1$
- Robust decoding quorum: $q_{\text{open}} = 2t + 1 \le n$
- Evaluation points: $x_i = \text{BinaryElem32::from}(i + 1)$ for
  $i \in \{0, \dots, n - 1\}$ (matching `encode_vss` / `verify_vss_shard` in
  `zoda.rs`).

### 1.2 Deterministic $O(n^3)$ Berlekamp–Welch Decoding

`open_verified` decodes public/masked degree-$\le t$ polynomials using a
precomputed Lagrange fast-path matrix with deterministic **Berlekamp–Welch
Reed-Solomon decoding** fallback (`berlekamp_welch_decode`):

- Fast path checks agreement on $\ge 2t + 1$ points using precomputed
  Lagrange dot products (zero allocations, zero inversions per word).
- When corruptions are present, solves $Q(x_i) \oplus y_i E(x_i) = 0$ (monic
  error locator $E$ of degree $e \in \{1, \dots, e_{\max}\}$, $\deg(Q) \le t + e$)
  via Gaussian elimination over `GF(2^32)`, divides $P = Q / E$ exactly, and
  verifies agreement on $\ge 2t + 1$ points — guaranteed recovery for **any**
  $\le t$ Byzantine corruptions at any committee size `n`.

### 1.3 Zero-Secret-Reconstruction Masked Resharing

`reshare_mpc_shares` **never** decodes private shares and **never** reconstructs
the underlying secret in RAM:

1. Each party $i$ sub-shares its private share $s_i$ into `new_cfg`.
2. `BEAVER_SACRIFICE_CHECKS = 5` independent uniform degree-`old_cfg.t` mask
   sharings $R_c(x)$ are dealt and sub-shared into `new_cfg`.
3. Only **after** all sub-sharings are fixed are 5 nonzero challenges
   $\gamma_0, \dots, \gamma_4 \in \mathbb{F}_{2^{32}}^\times$ sampled from the
   distributed coin flip $\mathcal{F}_{\text{coin}}$ (`mpc_coin_flip_gf32`).
4. Parties open and Berlekamp–Welch verify **only** the one-time-padded values
   $u^{(c)}_i = \gamma_c \cdot s_i \oplus r_{c,i}$ (0 bits leaked about $s_i$;
   catching any inconsistent dealer with soundness $\le 2^{-160}$).

### 1.4 Distributed Coin Flip `F_coin`, 5-Check Sacrifice & Identifiable Abort

- **No private-share Fiat-Shamir hashing:** `verify_beaver_triples_sacrifice_128`
  samples its **5** nonzero challenges $\alpha_0, \dots, \alpha_4$ via
  `mpc_coin_flip_gf32` (unbiased sum of $t + 1$ `OsRng` deals, resampling zero)
  — soundness error $\le 2^{-160}$ raw (`> 128`-bit even after a union bound
  over 60k+ batched triples).
- **Discarded-triple identifiable abort:** `degree_reduce_2t_to_t_with_trace`
  tracks each active dealer's `deg2t` sub-sharing. If a triple batch fails the
  5-check sacrifice, it is **immediately discarded** (never mixed with any
  secret), `identify_cheating_triple_dealers` opens the discarded $A(x), B(x)$
  polynomials to pinpoint every dealer whose sub-sharing $\ne A(x_i) B(x_i)$,
  excludes them, and retries (guaranteed output delivery against up to $t$
  Byzantine dealers).

### 1.5 Batched `SPN7` Hash & 256-Bit Tweaked `WOTS-SPN7`

`SPN7` (`x^7`) replaced the earlier Frobenius-shift / Bar-Ilan–Beaver inversion
design, so the live MPC kernel uses **zero** Frobenius reshares and **zero**
inversion openings.

`WOTS-SPN7` uses a single batched 16-round **`SPN7`** permutation over
`GF(2^32)` (`SPN7_STATE_WORDS = 8`, `SPN7_ROUNDS = 16`):

- $x \mapsto x^7$ bijection ($\gcd(7, 2^{32} - 1) = 1$, computed with 4 batched
  Beaver multiplications per round and **zero reshares**),
- $8 \times 8$ Cauchy MDS linear mixing + BLAKE3 round constants,
- Davies–Meyer feed-forward $\text{perm}(x) \oplus x$.

A per-step `TripleCursor` pre-generates and 5-check-sacrifices all triples for
each parallel step once. On top of `mpc_spn7_gf32_hash_batch`, `mpc_wots_keygen`
and `mpc_wots_sign` produce publicly verifiable constant-size 1-of-1 signatures:

- **Full 256-bit message digest:** `WOTS_MSG_CHAINS = 64` nibbles +
  `WOTS_CSUM_CHAINS = 3` checksum nibbles = **67 chains** (`W = 16`, max
  checksum $64 \times 15 = 960 < 4096 = 16^3$).
- **MPC coin-flipped salt:** 256-bit `salt` sampled via
  `mpc_coin_flip_bytes_32` (no coordinator grinding).
- **Per-step domain tweaks:** public tweak
  `T(epoch, pk_seed, chain_idx, step_idx)` XORed before every chain step (RFC
  8391 / FIPS 205 multi-target resistance; 0 Beaver muls, 0 rounds).
- **Non-`Clone` one-time key & burn-before-open atomic opening:**
  `MpcWotsOneTimeKey` forbids cloning, computes **all 67 chains** in secret-shared
  form with zero intermediate openings, **sets `consumed = true` and zeroizes
  all secret shares before opening**, and releases all 67 chains in **one
  single atomic `open_verified`** batch.
- `verify_mpc_wots_sig(pk, msg, sig)` requires **zero secrets** and verifies
  against `MpcWotsPublicKey { epoch, key_index, pk_seed, root }`.

---

## 2. External `pd custody-coordinator` Status

In `crates/bin/pd/src/custody_daemon.rs`:

- `custody_merkle_root_hex` is computed **only** from the full pinned
  `CustodyOperatorManifest` (never from the responding subset, preventing
  subset leakage through the root hash).
- Responses are truncated to **exact `threshold`** cryptographically verifiable
  Bonsai-160 partial signatures (`verified_signers == threshold`), preventing
  excess-responder count leakage while preserving full public verifiability.
- An earlier unconstrained PCS-only wrapper (`FixedThresholdCustodyProof`) was
  **intentionally removed** after internal review confirmed Ligerito's raw
  `prove_zk_with_evaluations` does not enforce R1CS/ZeroCheck signature
  constraints.

---

## 3. Formal Verification (Lean 4 — `146/146` Theorems)

All theorems are proved in pure Lean 4 (zero Mathlib, zero `sorryAx`, zero
custom axioms):

- `fv/PenumbraV2/JoinAndMpc.lean` (10 theorems): observer `> 2/3` QC bounds,
  quorum overlap, 1-epoch validator admission delay, `4..=100` active cap,
  `ZodaMpcConfig` BFT bounds, characteristic-2 Beaver exactness, retained Bar-Ilan–Beaver
  algebra (no longer invoked by `SPN7` / `WOTS-SPN7`), exact-threshold quorum truncation, and `simplex-join --force` key
  preservation.
- `fv/PenumbraV2/SecretSharingPrivacy.lean` (12 theorems):
  - `shamir_t_privacy_bijection` & `shamir_t_privacy_poly_degree_preserved`
  - `zoda_vss_joint_t_privacy_bijection`
  - `beaver_open_zero_leak_bijection`
  - `bar_ilan_open_nonzero_zero_leak_bijection` &
    `bar_ilan_zero_input_forces_zero_open` (retained algebraic proofs; unused by `SPN7`)
  - `beaver_sacrifice_detects_corrupted_triple`
  - `wots_checksum_forbids_strict_advance`
  - `masked_reshare_zero_leak_bijection` (0-bit leak on $\gamma \cdot s_i + r_i$)
  - `spn7_bijection_gcd_gf32` ($\gcd(7, 2^{32} - 1) = 1$, explicit inverse)
  - `wots_onetime_watermark_forbids_reuse` (burn-before-open forbids any second sign)
  - `wots_256bit_checksum_bound` ($64 \times 15 = 960 < 4096 = 16^3$)
