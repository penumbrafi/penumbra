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

## 6. Runtime Activation Gate & Wired Wire Protocol (Issue #52)

### 6.1 Wired `ProposeAccidentalComputer` Flow (`replicated.rs`)

- Appended `ReplicatedWireMsg::ProposeAccidentalComputer` (preserving all existing `postcard` enum tags) carrying `(header, slot_time_ms, v1_tx_ids, pq_tx_ids, shard, proof, state_diff_bytes)` plus `BufferedReplicatedProposal::AccidentalComputer` for early views `1..=4`.
- `ReplicatedP2pConfig` now takes explicit `chain_id_hash: Hash32` and `accidental_computer: AccidentalComputerEpochConfig` (defaulting to `activation_epoch: None` in `pd simplex-start`; never controlled by per-node env flags).
- **Leader path (`lead_proposal`):** Only runs when `decide_propose_mode` returns `UseAccidentalComputer` for `current_epoch`. Builds the deterministic `state_diff_bytes` over `(height, view, zoda_root, v1_tx_ids, pq_tx_ids)`, commits its digest via `state_diff_root`, derives `ZodaTranscriptBinding::from_shard`, proves under `AdmissionPolicy::Release128`, and re-checks `prove_budget_ms` — falling back cleanly to `ProposeCompact` (or `Propose`) and incrementing `ac_fallbacks` on oversize blocks, errors, or budget overrun.
- **Provisional `post_app_hash` note:** Because `replicated.rs` proposes before `pd simplex-start` executes the block, `lead_proposal()` currently binds a deterministic pre-execution commitment `ac_pending_post_app_hash(prev_app_hash, zoda_root, slot_time_ms, state_diff_root)`. Once full in-circuit execution proving lands, this slot will bind the proved post-execution JMT root directly.
- **Validator fast path (`handle_propose_accidental_computer`):** Enforces (before touching persistent HWM or signing `NotarizeVote`):
  1. `self.accidental_computer.is_active_at_epoch(header.view / self.views_per_epoch)` (strict epoch gate),
  2. bounded `v1_tx_ids`, `pq_tx_ids`, `header.da_payload_bytes`, `proof.r1cs_proof.pcs.len()`, and `state_diff_bytes` (`<= MAX_SINGLE_TX_BYTES`),
  3. ordered tx-ID binding: `state_diff_root(build_ac_state_diff_bytes(...)) == proof.statement.state_diff_root` (prevents a Byzantine leader from stripping `state_diff_bytes: None` and substituting forged tx IDs when `skip_da_reencode == true`),
  4. `proof.statement.chain_id_hash == self.chain_id_hash`,
  5. `verify_accidental_computer_fast_path(...)` (single ZODA shard check + `ZodaTranscriptBinding` + all header/state/time checks + `Release128` R1CS verification — **zero full-block DA re-encoding**),
  6. `verify_state_diff_sidecar(&proof.statement.state_diff_root, state_diff_bytes.as_deref())`.
  Missing tx bodies reuse bounded `RequestProposalTxs` / `ProposalTxs` pull with `skip_da_reencode: true` and retain `state_diff_bytes` on `StagedReplicatedProposal` for next-leader handoff.

### 6.2 Unified AC + `LigeritoPqBatchV1` Proving & Go/No-Go Status (Milestones A–B)

- **Unified proof (`99d9e3d52`):** `AccidentalComputerStatement` (`penumbra2-ac-statement-v2`) now commits `(pq_tx_count, pq_txs_root, batch_vision_root, total_fees)`, and `prove_accidental_computer_with_pq_txs` proves BOTH `ZodaTranscriptBinding` AND the shared `LigeritoPqBatchV1` Vision-4 + 65-bit balance + 72-bit fee-sum constraints inside ONE `Release128` Ligerito proof (wired directly into `replicated.rs::lead_proposal()` with cached verifier `Cs` skeleton & `shape_digest`).
- **Benchmark Go/No-Go status (`9f2472934`, `docs/benchmarks/zoda-block-proof-bench.md`, `atomman`):**
  - `zoda_encode_ms` @ `tx_count = 64` (13.0 MiB): **`728.92 ms` → `63.00 ms` (11.6× faster)**.
  - `prove_ms_p95` @ `tx_count = 64`: **`962.65 ms` → `613.17 ms` (−36.3%)**.
  - `verify_ms` @ `tx_count = 64`: **`315.85 ms` → `116.30 ms` (2.7× faster)**.
  - `est_total_ms` @ `tx_count = 16`: **`770.93 ms` → `410.60 ms` (27.4% of `1500 ms`, GO)**.
  - `est_total_ms` @ `tx_count = 64`: **`2257.42 ms` → `1042.47 ms` (69.5% of `1500 ms`, GO — `82.5 ms` headroom below the 75% `1125 ms` threshold even under host load `17.1`!)**.
- **Activation & follow-up roadmap:**
  - Runtime activation remains conservatively defaulted to `activation_epoch: None` until governance schedules `activation_epoch: Some(E)` at an epoch boundary.
  - High-TPS burst blocks (`pq_tx_count > max_pq_txs`, e.g. `256 tx/blk` / `105+ TPS` on EPYC) automatically bypass proving via `FallbackCompact` to `#49` compact proposals with zero slowdown.
  - Zero-copy shared Merkle tree (`ligero_commit` SHA-256 non-systematic vs ZODA BLAKE3 systematic) awaits upstream `ligerito v0.11+`, and full recursive tx/DEX/QMDB zkVM execution proving (replacing provisional `ac_pending_post_app_hash`) remains a separate v3 milestone.

### 6.3 Security Review & Hardening Checklist (Z3)

- **Post-state mode downgrade guard:** `AcPostStateMode::{ProvisionalCommitment, FullExecutionProof}` and `verify_ac_post_state_mode` reject provisional commitments whenever full execution validity is required (`ac_post_state_mode_cannot_downgrade` in `fv/PenumbraV2/AccidentalComputer.lean`).
- **Bounded verifier/shape caches:** `MAX_VERIFIER_SKELETON_CACHE_ENTRIES = MAX_BLOCK_PQ_TXS + 1` and `MAX_SHAPE_CACHE_ENTRIES = 256` prevent adversarial `(pq_count, total_fees)` pairs from growing prover/verifier caches unboundedly.
- **Replay resistance:** `chain_id_hash`, `height`, `view`, `parent_hash`, `prev_app_hash`, `slot_time_ms`, and `pq_txs_root` are all bound inside `penumbra2-ac-statement-v2` (`ac_statement_replay_resistance`).
- **Pre-decode DoS cap:** `MAX_ACCIDENTAL_COMPUTER_PROOF_BYTES = 1 MiB` enforced strictly before deserialization.
