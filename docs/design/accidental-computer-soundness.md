# Accidental Computer Mode (ZODA → Ligerito): Soundness & Design Note

**Issue:** #52 (`consensus-simplex: critical-path Accidental Computer (ZODA -> Ligerito) mode`)  
**Status:** Standalone cryptographic binding + design only. **Runtime activation is strictly disabled (`activation_epoch: None`)** and gated on PR #51's `--release` benchmark Go/No-Go gate.  
**Module:** [`crates/pq/consensus-simplex/src/accidental_computer.rs`](../../crates/pq/consensus-simplex/src/accidental_computer.rs)  
**Wire compatibility:** Zero changes to `SimplexBlockHeader` (`penumbra2-simplex-header-v1`). Future `ReplicatedWireMsg` integration must append new variants at the end of the enum to preserve `postcard` discriminants.

---

## 1. Motivation & Goal

In standard Simplex replicated execution, every validator receives the full DA block payload, verifies/re-encodes ZODA shards, and re-executes transactions before committing. **Accidental Computer mode** exploits the fact that ZODA Data Availability encoding and Ligerito PCS commitments operate over compatible binary-field Reed-Solomon codes (`GF(2^32)` embedded into `GF(2^128)`):

- The slot leader produces **one** ZODA DA encoding (committed via `zoda_root`) and **one** `Release128` Ligerito R1CS proof attesting to the block's state transition (`prev_app_hash → post_app_hash`).
- Fast-path validators verify **only their own `ZodaShard`** plus the compact proof under `AdmissionPolicy::Release128`, with **zero full-block re-encoding** and strictly lower network ingress whenever `payload_len > shard_bytes + proof_bytes`.

---

## 2. Reduction from `zoda.rs` Codeword to Ligerito PCS Transcript

### 2.1 Existing ZODA Encoding (`crates/pq/consensus-simplex/src/zoda.rs`)

Given payload bytes of length `original_len <= MAX_ZODA_PAYLOAD_BYTES` and parameters `(k, n)` with `1 <= k <= n <= MAX_ZODA_SHARDS`:

1. **Systematic layout:** `total_words = original_len.div_ceil(4).max(k)`, `shard_words = total_words.div_ceil(k)`. The payload populates `k` systematic rows `data_rows[0..k]` of length `shard_words` over `GF(2^32)` (`BinaryElem32`).
2. **Padding enforcement:** `check_systematic_padding(shard_index, original_len, words)` enforces zero-padding for all bytes at offsets `>= original_len` (including upper unused bytes of a partial trailing `u32` word). This prevents distinct tail encodings from sharing the same `original_len` while differing in non-canonical padding bits.
3. **MDS RS extension:** Parity rows `k..n` are evaluated via Lagrange interpolation over evaluation points `eval_point(idx) = BinaryElem32::from(idx as u32)`.
4. **Merkle commitment:** Each row is hashed via `shard_leaf_hash(index, original_len, k, n, words)` under domain `b"penumbra2-zoda-shard"`, producing `merkle_root`.
5. **Metadata commitment:**
   ```text
   meta_root = BLAKE3("penumbra2-zoda-meta-v2", k || n || original_len || merkle_root)
   ```
   (Canonical `pub(crate) fn zoda_meta_root` in `zoda.rs`.)
6. **Fiat-Shamir RS consistency checks:** For `m ∈ 0..ZODA_CHECK_POLY_COUNT` (`ZODA_CHECK_POLY_COUNT = 4`), challenges `α_{m,col} ∈ GF(2^32)` are derived from BLAKE2b-512 keyed by `meta_root` with personalization `b"p2-zda-chal-v2\0\0"`. Each check polynomial stores `q_m[j] = Σ_col α_{m,col} · data_rows[j][col]` for `j ∈ 0..k`.
7. **DA root:**
   ```text
   zoda_root = BLAKE3("penumbra2-zoda-da-root-v2", meta_root || 4 || len(q_m) || q_m...)
   ```
   (Canonical `pub(crate) fn zoda_da_root` in `zoda.rs`.)

### 2.2 Tower Embedding `GF(2^32) → GF(2^128)`

In [`r1cs_proof.rs`](../../crates/pq/pq-pool/src/r1cs_proof.rs), `GF(2^128) = GF(2)[X]/(X^128 + X^7 + X^2 + X + 1)` is viewed as a degree-4 vector space over the embedded subfield `GF(2^32)` using basis:

```text
β = {1, x, x^2, x^3}     (where x = fe(2))
```

Each `GF(2^128)` witness element `w` decomposes uniquely and branchlessly into 4 `GF(2^32)` limbs `[t_0, t_1, t_2, t_3]` satisfying `w = Σ_{j=0..3} lift(t_j) · β_j`. Conversely, any sequence of 4 `GF(2^32)` words from a ZODA systematic row maps losslessly to one `GF(2^128)` element via `recompose`. Because `ZODA_CHECK_POLY_COUNT = 4`, a linear combination check in `GF(2^32)` achieves 128-bit proximity soundness (`4 × 32` bits), matching the `GF(2^128)` field soundness target of Ligerito `AdmissionPolicy::Release128` (`log_inv_rate = 3`, `grind_bits = 0`).

### 2.3 Fiat-Shamir Domain Separation & Closing the Codeword-A vs Codeword-B Gap

A naive design that proves a statement mentioning only `header.zoda_root` without binding the validator's received shard transcript allows a **double-commitment attack**: a malicious proposer could deliver a valid shard from codeword `A` (`zoda_root_A`) alongside a valid proof constructed over a different codeword `B` (`zoda_root_B`) or forged check polynomials.

In `accidental_computer.rs`, we close this gap at three independent layers:

1. **Canonical `ZodaTranscriptBinding` derivation:** Validators call `ZodaTranscriptBinding::from_shard(shard, header.zoda_root)` *after* `verify_shard_for_config(&header.zoda_root, shard, expected_cfg)` and `shard.original_len as u64 == header.da_payload_bytes`. This recomputes `check_polys_digest`, `meta_root = zoda_meta_root(...)`, and checks `zoda_da_root(&meta_root, &shard.check_polys) == header.zoda_root`. Fast-path verification requires exact structural equality `binding == proof.zoda_binding`.
2. **Domain-separated Fiat-Shamir context:** The R1CS prover and verifier initialize the Ligerito transcript under domain `ACCIDENTAL_COMPUTER_DOMAIN = b"penumbra2-accidental-computer-v1"` and 96-byte context:
   ```text
   ctx = statement.statement_digest() || zoda_binding.binding_digest() || statement.state_diff_root
   ```
   where:
   - `statement_digest` commits `b"penumbra2-ac-statement-v1"` over `(chain_id_hash, parent_hash, header_digest, zoda_root, prev_app_hash, post_app_hash, height, view, slot_time_ms, tx_count, state_diff_root)`.
   - `binding_digest` commits `b"penumbra2-ac-zoda-binding-v1"` over `(k, n, original_len, merkle_root, meta_root, check_polys_digest, zoda_root)`.
3. **In-circuit Vision-4 binding (all public inputs allocated before witnesses):**
   - Public inputs (12 `F` = 6 digests): `stmt_digest`, `zoda_binding_digest`, `zoda_root`, `prev_app_hash`, `post_app_hash`, `state_diff_root`.
   - Witness variables: `meta_root`, `check_polys_digest`, `codeword_digest`.
   - Constraints:
     - `meta_root_wit == zoda_binding.meta_root` and `check_polys_digest_wit == zoda_binding.check_polys_digest`.
     - `zoda_link = Vision4(AC_ZODA_LINK_VISION_DOMAIN, meta_root, check_polys_digest, zoda_root)`.
     - `codeword_digest == Vision4(AC_CODEWORD_VISION_DOMAIN, stmt_digest, zoda_binding_digest, prev_app_hash, post_app_hash, state_diff_root, zoda_link)`.

Because `proof.zoda_binding` is checked equal to the verified shard's binding before running `verify_accidental_computer`, pairing a valid proof for codeword `B` with a valid shard for codeword `A` fails immediately with `ZodaBindingMismatch`, and any post-prove tampering of statement or binding fields fails `Release128` R1CS verification.

---

## 3. What `ZodaTranscriptBinding` Guarantees Today vs Full Shared-Codeword Opening

Be explicit about the trust boundary between this standalone PR and the eventual zero-trust shared-codeword phase:

| Property | Guaranteed Today (`ZodaTranscriptBinding` + Vision-4 R1CS) | Required for Full Zero-Trust Shared-Codeword Proof |
|---|---|---|
| Shard belongs to `header.zoda_root` & matches `ZodaConfig` | **Yes** (`verify_shard_for_config` + `check_systematic_padding`) | Same |
| Codeword-A vs Codeword-B swap rejected | **Yes** (`from_shard` equality + Vision-4 + FS context) | Same |
| Replay across `height`, `view`, `parent_hash`, `slot_time_ms`, `prev_app_hash`, `tx_count`, `header_digest` | **Yes** (fast-path header checks + FS binding) | Same |
| Tampered `post_app_hash` / `state_diff_root` rejected | **Yes** (public inputs + FS + `Release128` R1CS) | Same |
| Soundness of proving the actual block execution trace inside the *same* RS matrix committed by `zoda_root` | **No — not yet.** Today `codeword_digest` is a Vision-4 binding over the statement and `ZodaTranscriptBinding`; it does not open Ligerito PCS columns inside the ZODA Merkle tree itself. | **Yes.** Must unify the ZODA `GF(2^32)` systematic matrix and Ligerito `ZkLayout` matrix (matching blowup rate `1/8`, domain points, and blinding rows/cols), prove execution constraints (PR #51 `BlockProofStatement`), and verify Ligerito column-folding queries directly against `zoda_root`'s leaf openings. |
| `chain_id_hash` binding | Bound in `statement_digest` (and `replicated.rs` callers MUST assert `proof.statement.chain_id_hash == node_chain_id_hash`) | Same |

**Security rule:** Until the shared-codeword Ligerito opening proof and full execution-trace circuit from PR #51 are stacked and benchmarked, validators MUST NOT rely on this standalone binding alone as a substitute for full transaction execution against Byzantine leaders.

---

## 4. Next-Leader Post-State Continuity: State-Diff Sidecar vs `k`-Shard Reconstruction

When a validator accepts a block on the fast path without executing every tx in full, the **next slot leader** needs the post-execution state delta to execute transactions for height `H + 1` on top of `post_app_hash`. There are two options:

| Approach | Latency on Critical Path | Bandwidth | Failure Mode / Trade-off |
|---|---|---|---|
| **Option A: Authenticated state-diff sidecar (`state_diff_root`)** | **~1 RTT** (piggybacked on proposal or fetched immediately after Notarize QC) | Small (only changed JMT keys/leaves, nullifiers, note commitments — orders of magnitude smaller than ephemeral Ligerito tx proofs) | Next leader verifies `state_diff` hashes to `proof.statement.state_diff_root` and applies it to `prev_app_hash` to match `post_app_hash`. Fallback to Option B if sidecar is missing or corrupted. |
| **Option B: `k`-shard ZODA reconstruction** | Higher (wait for `k` distinct valid shards + Lagrange interpolation + full tx re-execution) | `k × shard_bytes` (~`k/n` to `>1×` payload depending on rate) | Always available as long as DA holds (guaranteed by `NotarizeVote` quorum). Acts as the unconditional safety fallback when Option A is unavailable. |

**Design choice:** Commit `state_diff_root` in `AccidentalComputerStatement` and the Fiat-Shamir context today (already implemented). On the leader handoff path, prefer Option A (authenticated state-diff sidecar verified against `state_diff_root` and `post_app_hash`) for sub-slot continuity, and automatically fall back to Option B (`k`-shard reconstruction + re-execution) on timeout or digest mismatch.

---

## 5. Epoch-Boundary Activation & Graceful Fallback

### 5.1 Deterministic Epoch Activation (Never Per-Node Env Flags)

Enabling or disabling Accidental Computer mode via per-node environment variables would split the validator set into incompatible proposal/verification rules and cause stalls or forks. Therefore:

- Activation is governed exclusively by `AccidentalComputerEpochConfig { activation_epoch, prove_budget_ms, max_pq_txs }`, distributed identically via chain/epoch configuration.
- `Default` sets `activation_epoch: None` (**strictly disabled by default**).
- `is_active_at_epoch(epoch)` returns `true` iff `activation_epoch == Some(act) && epoch >= act`.
- All validators switch cleanly on the exact same epoch boundary.

### 5.2 Timeout & Oversize Fallback to Compact Proposals

For a 2,000 ms slot clock with 1,500 ms nullify timeout, `prove_budget_ms` defaults to `800 ms` (leaving ≥ 700 ms margin for shard fan-out, verification, and vote aggregation). `decide_propose_mode(cfg, epoch, pq_tx_count, elapsed_ms)` cleanly returns:

- `FallbackCompact { reason: "accidental_computer_inactive_for_epoch" }` before `activation_epoch` (or when `None`).
- `FallbackCompact { reason: "block_pq_tx_count_exceeds_limit" }` when `pq_tx_count > cfg.max_pq_txs` (oversize block).
- `FallbackCompact { reason: "prove_budget_exceeded" }` when `elapsed_ms >= cfg.prove_budget_ms` (approaching timeout).
- `UseAccidentalComputer` otherwise.

Because compact (Issue 1) proposals remain valid at every epoch, fallback preserves liveness with zero unintended nullifications.

---

## 6. Runtime Activation Gate (PR #51 Go/No-Go)

**Runtime activation remains strictly gated (`activation_epoch: None`) on PR #51's `--release` benchmark Go/No-Go gate:**

1. PR #51 must land `BlockProofStatement` and produce real `--release` timings for block proving and verification under `AdmissionPolicy::Release128`.
2. Go criteria before scheduling any `activation_epoch: Some(E)`:
   - Proving time p99 at `max_pq_txs` fits comfortably within `prove_budget_ms` (leaving margin below `nullify_timeout_ms`).
   - Fast-path validator verify time (single shard + `Release128` proof) is strictly faster than full-block re-execution on target validator hardware.
   - Measured average validator ingress (`shard + proof + header`) is strictly lower than full-block broadcast at realistic block sizes.
   - Shared-codeword Ligerito opening proof (Section 3) is implemented and audited before treating proofs as zero-trust replacements for re-execution.
