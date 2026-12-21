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

This document specifies the two post-quantum mechanisms implemented in
`crates/pq/consensus-simplex/src/zoda_mpc.rs` and
`crates/bin/pd/src/custody_daemon.rs`, dynamic epoch-boundary validator
admission, and their Lean 4 formal verification proofs in
`fv/PenumbraV2/JoinAndMpc.lean`.

---

## 1. ZODA-VSS `GF(2^32)` Threshold MPC (`zoda_mpc.rs`)

For authorization domains where the verifier can check a `GF(2^32)`-friendly
hash-based PRF (eliminating **both** Leak #1 and Leak #2), validators run
honest-supermajority MPC directly on top of `ZODA-VSS` Shamir shares over
`BinaryElem32` (`GF(2^32)`).

### 1.1 Parameters & Trust Model

```rust
pub struct ZodaMpcConfig {
    pub n: usize, // committee size
    pub t: usize, // corruption bound (degree of Shamir polynomial)
}
```

`ZodaMpcConfig::validate` enforces:

$$t \ge 1 \qquad \text{and} \qquad n \ge 3t + 1$$

matching Simplex BFT's exact honest-supermajority assumption ($f = t < n/3$).

- Reconstruction threshold: $k = t + 1$
- Robust opening quorum: $q_{\text{open}} = 2t + 1 \le n$
- Evaluation points: $x_i = \text{BinaryElem32::from}(i + 1)$ for party
  $i \in \{0, \dots, n - 1\}$ (matching `encode_vss` / `verify_vss_shard` in
  `zoda.rs`).

### 1.2 Verifiable Sharing, 0-Round Linear Ops & Dealerless Resharing

- **Sharing (`share_secret_words`):** Deals `GF(2^32)` words via `encode_vss`
  with degree `t` (`k = t + 1`) and verifies every shard against the
  `ZodaVssCommitment` (4 blinded random linear checks, 128-bit dealer soundness).
- **0-round local operations:**
  - `add_shares`: $[x + y]_i = [x]_i \oplus [y]_i$ (characteristic-2 addition)
  - `add_public_const`: $[x + c]_i = [x]_i \oplus c$
  - `scale_share`: $[\alpha x]_i = \alpha \cdot [x]_i$
- **Robust opening (`open_verified`):** Requires at least $2t + 1$ distinct
  parties in `0..n`, interpolates a degree-$t$ polynomial over `GF(2^32)`, and
  accepts only if at least $2t + 1$ shares agree — tolerating up to $t$
  Byzantine corrupted shares and failing closed otherwise.
- **Dealerless key-preserving resharing (`reshare_mpc_shares`):** Requires
  $\ge 2t + 1$ input shares, selects a verified consistent $k = t + 1$ subset
  matching $\ge 2t + 1$ shares across **every** word (filtering out up to $t$
  Byzantine shares and failing closed otherwise), and re-shares linearly via
  Lagrange weights $\lambda_j(0)$ without reconstructing the secret.

### 1.3 Dealerless Beaver Multiplication & Bar-Ilan–Beaver Inversion

- **Beaver triples (`generate_beaver_triples` + `verify_beaver_triples_sacrifice`):**
  1. Generate random shared vectors $[a], [b]$ by summing $t + 1$ independent
     `ZODA-VSS` deals (secret unknown to any coalition of size $\le t$).
  2. Each party computes the local degree-$2t$ product $a_i \cdot b_i$.
  3. BGW/DN degree reduction (`degree_reduce_2t_to_t`) re-shares each local
     product with degree $t$ and combines across $2t + 1$ parties using Lagrange
     weights at $X = 0$, yielding degree-$t$ shares $[c = a \cdot b]$.
  4. **Malicious sacrifice check:** Consumes an independent check triple
     $([a'], [b'], [c'])$ under a fresh random nonzero $\alpha \in \mathbb{F}_{2^{32}}$:
     opens $\rho = \alpha a \oplus a'$, $\tau = b \oplus b'$, and
     $\sigma = \alpha c \oplus c' \oplus \rho b' \oplus \tau a' \oplus \rho\tau = \alpha(c \oplus ab)$,
     rejecting any corrupted triple fail-closed if $\sigma \ne 0$.
- **1-round Beaver multiplication (`mpc_mul_beaver`):**
  Given $[x], [y]$ and triple $([a], [b], [c])$:
  1. Open $d = x \oplus a$ and $e = y \oplus b$ via `open_verified`.
  2. Compute locally in `GF(2^32)`:
     $$[z] = [c] \oplus (d \cdot [b]) \oplus (e \cdot [a]) \oplus (d \cdot e)$$
  In characteristic 2, all cross terms cancel identically: $z = x \cdot y$.
- **1-round Bar-Ilan–Beaver inversion (`mpc_inv_gf32`):**
  1. Sample nonzero random shared $[r]$.
  2. Compute $[u] = [x \cdot r]$ via `mpc_mul_beaver` and open $u$ via
     `open_verified` (rejecting $u = 0$).
  3. Compute public $u^{-1}$ in `GF(2^32)` and scale locally:
     $$[x^{-1}] = u^{-1} \cdot [r]$$

### 1.4 `VisionGf32Prf` & Constant-Size 1-of-1 PQ Threshold Signatures

`VisionGf32Prf` uses an 8-word (`256-bit`) state over `GF(2^32)` and 8 rounds:

1. Initialize state $s = \text{sk} \oplus \text{expand}(\text{msg})$.
2. For each round $r \in \{0, \dots, 7\}$:
   - Nonlinear S-box: $s_j \mapsto s_j^{-1}$ in `GF(2^32)` (0 maps to 0 in the
     plaintext reference; MPC fails closed if an opened mask product is 0).
   - Invertible $8 \times 8$ Cauchy MDS layer
     $M_{i,j} = ((0\text{x}1000 + i) \oplus (0\text{x}2000 + j))^{-1}$ plus
     BLAKE3-derived round constants.
3. Open only the final 32-byte digest (`mpc_vision_gf32_prf`).

`mpc_threshold_sign_1of1` emits a single constant-size `MpcThresholdSignature`
with zero signer bitmask and zero `|S|` leak — bit-for-bit identical in wire
shape and size to a single-user key authentication tag, eliminating both Leak #1
and Leak #2.

---

## 2. Fixed-`t` Ligerito `Qrom128` HVZK Custody Proofs

For external `pd custody-node` operators signing independently with
Bonsai-160 (`zcash-pq-bonsai` backend), `pd custody-coordinator` now eliminates
**Leak #1** by default:

1. Computes the canonical BLAKE3 Merkle root over sorted
   `(signer_index, bonsai_pk)` manifest entries
   (`compute_custody_manifest_root`).
2. After collecting $\ge t$ verified partial signatures, deterministically
   sorts by `signer_index`, **truncates to exactly `t`** (discarding any extra
   responders above `t`), and produces a fixed-`2^16` Ligerito `Qrom128`
   HVZK proof (`FixedThresholdCustodyProof`) bound to
   `(custody_epoch, custody_merkle_root, withdrawal_digest, threshold)`.
3. In default PQ mode (`include_raw_partials = false`):
   - `verified_signers` is clamped to exactly `threshold`.
   - `partial_signatures` is omitted (empty), exposing zero signer indices.
4. `verify_fixed_threshold_custody_proof` enforces `SecurityProfile::Qrom128`,
   `MAX_LIGERITO_PROOF_BYTES`, exact root/digest/threshold binding, and full
   Ligerito HVZK verification via `verify_zk_with_evaluations`.

> **Honest Note on Leak #2:** Fixed-`t` custody proofs completely hide *which*
> operators signed and *how many* responded above `t`, which is sufficient for
> public bridge vaults where the validator committee is already public. Hiding
> whether a *shielded spend* is `1`-of-`1` vs. `t`-of-`n` without ZODA-VSS MPC
> requires either a uniform fixed-size spend circuit (for small `t`) or a
> uniform recursive outer proof on the verifying chain.

---

## 3. Dynamic Epoch-Boundary Validator Admission

`DriverCmd::ApplyEpochValidatorSet` in
`crates/pq/consensus-simplex/src/replicated.rs` prepares permissionless
stake-gated validator rotation identically on testnet and mainnet:

- `validate_epoch_validator_set_schedule` enforces:
  - Mandatory **1-epoch activation delay** (`active_epoch > current_epoch`).
  - Bounded active set (`4 <= active_validator_limit <= 100`).
  - Non-zero, unique 40-byte Bonsai root keys and non-zero voting powers.
  - Deterministic ranking by `(voting_power DESC, bonsai_pk ASC)`, truncated to
    `active_validator_limit`.
- Pending schedules are exposed on `GET /consensus/validators` under
  `pending_epoch_schedules` and applied atomically inside
  `maybe_rollover_epoch` when consensus enters `active_epoch`.

---

## 4. Formal Verification (Lean 4 — `JoinAndMpc.lean` & `SecretSharingPrivacy.lean`)

All 16 theorems across both modules are proved in pure Lean 4 (zero Mathlib,
zero `sorryAx`, zero custom axioms), bringing the suite to **140/140** theorems:

### Wave 5 (`fv/PenumbraV2/JoinAndMpc.lean`)

| Theorem | Property Proved |
|---|---|
| `observer_qc_requires_two_thirds_stake` | Accepted observer blocks hold strictly $> 2/3$ stake in both `Notarize` and `Finalize` QCs |
| `observer_qc_quorum_overlap_gt_one_third` | Any two accepted observer quorums overlap in strictly $> 1/3$ of total stake |
| `epoch_admission_enforces_one_epoch_delay` | Validated schedules satisfy `activeEpoch >= currentEpoch + 1` |
| `epoch_admission_respects_active_limit` | Validated active validator sets are bounded to `4..=100` |
| `zoda_mpc_bft_threshold_sound` | Valid `ZodaMpcConfig` guarantees `t >= 1`, `2t + 1 <= n`, and `3t < n` |
| `zoda_mpc_char2_beaver_exact` | Characteristic-2 Beaver identity `c + db + ea + de = xy` (zero axioms) |
| `zoda_mpc_bar_ilan_inversion_exact` | Bar-Ilan–Beaver inversion `x * (r * uInv) = 1` (zero axioms) |
| `custody_fixed_threshold_no_excess_leak` | Default PQ custody output clamps `verifiedSigners` to exact `threshold` |
| `custody_fixed_threshold_zero_index_leak` | Default PQ custody output emits `[]` for `partial_signatures` |
| `simplex_join_force_preserves_existing_keys` | `pd simplex-join --force` preserves existing `validator.seed` and `kms.key` |

### Information-Theoretic Non-Leakage (`fv/PenumbraV2/SecretSharingPrivacy.lean`)

| Theorem | Property Proved |
|---|---|
| `shamir_t_privacy_bijection` | Vanishing-poly shift is a bijection sending `P(0) = s1` to `s2` with all `|xs|` adversary shares unchanged |
| `zoda_vss_joint_t_privacy_bijection` | Joint map `(P, B) ↦ (P + Δ, B + αΔ)` keeps all adversary secret/blinding shares AND the entire public check polynomial `Q(x)` identical |
| `beaver_open_zero_leak_bijection` | Masking map `(a, b) ↦ (x + a, y + b)` is a bijection on `α × α` (0 bits leaked) |
| `bar_ilan_open_nonzero_zero_leak_bijection` | `r ↦ x · r` is a bijection on `F^\times` for nonzero `x` (0 bits leaked) |
| `bar_ilan_zero_input_forces_zero_open` | `0 · r = 0` for all `r` — proves exact 1-bit zero-input leakage boundary requiring fail-closed abort |
| `beaver_sacrifice_detects_corrupted_triple` | `σ = α·(c + ab)` is `0` iff honest for every nonzero `α` |

---

## 5. Honest Engineering Tradeoffs

- **Honest-supermajority vs. dishonest-majority:** `ZODA-VSS` degree reduction
  provides privacy against up to $f < n/3$ colluders (matching Simplex BFT).
  Dishonest-majority privacy (up to $n - 1$ colluders) would require SPDZ-style
  MACs and OT/VOLE preprocessing.
- **Arithmetic vs. binary-circuit L1 hashes:** Evaluating `VisionGf32Prf` or
  Rijndael over `GF(2^32)` requires only field inversions and XORs. Running
  `BLAKE2b` / `SHA-256` inside MPC for external L1s without algebraic hashes
  incurs binary carry-chain overhead and is practical only for low-frequency
  bridge withdrawals.
- **Latency boundary:** Multi-round MPC fits custody withdrawals and disputed
  escrow payouts (hundreds of ms to seconds), not 2-second per-block consensus
  votes (which remain non-interactive `WOTS+C`).
- **Signing vs. proving:** Threshold *signing* is practical via `ZODA-VSS` MPC;
  generating full shielded ZK proofs inside MPC remains impractical, so
  shielded L1 escrows keep the rotating prover/`nk` set separate from spend
  authorization.
