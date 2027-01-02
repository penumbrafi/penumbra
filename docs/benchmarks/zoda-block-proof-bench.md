# ZODA DA + `LigeritoPqBatchV1` Block Proof Benchmark (Issue #51)

Measured on branch `feat/simplex-async-block-prover` (worktree from `a70205a39`) via:

```bash
export CARGO_TARGET_DIR=/steam/rotko/penumbra-pr51-target
cargo run --release -p penumbra-pq-bench -- --block-proof
```

## Hardware & Environment

- **Host:** `atomman` (`Linux 7.4.0-ga79543c10b20 x86_64`)
- **CPU:** AMD Ryzen 9 7945HX with Radeon Graphics (1 socket, 16 physical cores / 32 threads, max 5462.7 MHz, L1d 16×32 KiB, L1i 16×32 KiB, L2 16×1 MiB, L3 2×32 MiB)
- **ISA flags (relevant):** `avx2`, `avx512f`, `avx512bw`, `avx512dq`, `avx512vl`, `avx512ifma`, `avx512vbmi`, `avx512vbmi2`, `gfni`, `vaes`, `vpclmulqdq`, `sha_ni`
- **Memory:** 93 GiB RAM (44 GiB used, 49 GiB available during run; 95 GiB swap)
- **Host load average during benchmark:** `27.70, 38.66, 46.40` (start) -> `21.88, 35.99, 45.22` (end) — measured on a shared host with background load; dedicated-node numbers should be at least as fast.

## Parameters & Methodology

- **Proving policy:** `ligerito::AdmissionPolicy::Release128` (`log_inv_rate = 3`, `grind_bits = 0`, `queries = 155`)
- **ZODA configuration:** `ZodaConfig::validators_7()` (`k = 3`, `n = 7`)
- **Transactions:** Real `PqTransaction`s proved via `PqTxProver` (1 spend, 1 output, `Fee = 10 upenumbra`)
- **Sampling:** 1 warmup iteration + 5 timed iterations per `tx_count` in `{1, 4, 16, 64}`
- **Peak RSS:** Linux `/proc/self/status` `VmHWM`
- **Estimated critical-path total:** `est_total_ms = zoda_encode_ms + prove_ms_p95 + 250.0 + verify_ms` (where `250.0 ms` models consensus/network overhead)
- **Go/No-Go threshold:** `est_total_ms <= 0.75 * nullify_timeout_ms` (`900.0 ms` at `1200 ms`; `1125.0 ms` at `1500 ms`)

### Proof Coverage Caveat

`LigeritoPqBatchV1Backend` proves:
1. Vision-4 hash-chain commitment (`batch_vision_root`) initialized from `(statement_digest, zoda_root, prev_app_hash, post_app_hash, pq_txs_root)` and folded over every PQ tx slot `0..stmt.pq_tx_count` (capped at `MAX_BLOCK_PQ_TXS = 64`).
2. Per-transaction 64-bit balance accounting (`outflow + fee == inflow` with 65-bit carry-checked addition).
3. Block total fee summation (`fee_sum == total_fees` with 72-bit accumulator).
4. Cryptographic binding of the Fiat-Shamir context to `blake3_hash(b"penumbra2-block-proof-ctx-v1", &(stmt_digest, batch_vision_root, total_fees))`.

It does **NOT** recursively verify individual transaction R1CS proofs, v1 Groth16 proofs, DEX batch clearing, or QMDB updates inside the circuit.

## Benchmark Results (`--release`)

| tx_count | constraints | wit_vars | payload_bytes | zoda_encode_ms | prove_ms_p50 | prove_ms_p95 | verify_ms | proof_bytes | peak_rss_mb | est_total_ms | % of 1200ms | % of 1500ms | verdict@1200 | verdict@1500 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|
| 1 | 5181 | 4218 | 204805 | 10.00 | 18.73 | 19.70 | 6.49 | 97591 | 46.2 | 286.19 | 23.8% | 19.1% | GO | GO |
| 4 | 15219 | 12552 | 813274 | 39.25 | 49.75 | 50.52 | 17.09 | 113496 | 46.2 | 356.87 | 29.7% | 23.8% | GO | GO |
| 16 | 55371 | 45888 | 3253352 | 152.83 | 158.90 | 164.74 | 54.66 | 131864 | 105.9 | 622.23 | 51.9% | 41.5% | GO | GO |
| 64 | 215979 | 179232 | 13011584 | 602.32 | 641.45 | 662.31 | 248.53 | 184726 | 367.9 | 1763.16 | 146.9% | 117.5% | NO-GO | NO-GO |

### Key Scaling Observations

- `tx_count = 64` fits comfortably inside `r1cs_proof`'s `MAX_LOG = 26` limit (`215,979` constraints, `179,232` witness vars).
- Proof size scales sublinearly: `97.6 KiB` (`n=1`) to `184.7 KiB` (`n=64`), well under `MAX_BLOCK_PROOF_BYTES = 1 MiB`.
- Peak RSS stays modest: `46.2 MiB` (`n=1..4`), `105.9 MiB` (`n=16`), `367.9 MiB` (`n=64`).
- ZODA DA encoding cost grows linearly with the ungrinded ~200 KiB/tx payload size: `10.00 ms` at `n=1` (`205 KiB`) vs `602.32 ms` at `n=64` (`13.0 MiB`).

## Issue #52 Milestone 1 Optimization Results (`--release`)

Measured on `penumbra2-pq-upgrade` (`3e187bf1c` baseline vs ZODA column-parallel + `r1cs`/`r1cs_proof` optimizations) on `atomman` (`CARGO_TARGET_DIR=/steam/rotko/penumbra-pr52-target`, `cargo run --release -p penumbra-pq-bench -- --block-proof`).

### Optimizations Applied (100% Bit-Identical Protocol & Proofs)
1. **`crates/pq/consensus-simplex/src/zoda.rs`:** Tiled parity shard generation across `(parity_row, col_chunk)`, parallelized `check_polys` generation across `(m, 16-word-aligned col_chunk)` with XOR reduction, and parallelized `verify_shard` check loops (verified bit-identical on a 600 KiB payload).
2. **`crates/pq/pq-pool/src/r1cs.rs`:** Exact pre-allocation of `shape_digest()` buffer (avoiding repeated Vec doublings) and `c == F::one()` fast path in `first_unsatisfied()`.
3. **`crates/pq/pq-pool/src/r1cs_proof.rs`:** 3-thread `A/B/C` parallelism + `c == F::one()` skip in `matrix_weights` and `ta/tb/tc` row evaluation, plus pre-allocated parallel `linear_claims` (`claims[0..3]`).

### Unoptimized Baseline (`3e187bf1c`, load average `8.94, 7.43, 7.97`)

| tx_count | constraints | wit_vars | payload_bytes | zoda_encode_ms | prove_ms_p50 | prove_ms_p95 | verify_ms | proof_bytes | peak_rss_mb | est_total_ms | % of 1200ms | % of 1500ms | verdict@1200 | verdict@1500 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|
| 1 | 5181 | 4218 | 204186 | 13.48 | 35.08 | 40.42 | 8.84 | 98701 | 45.4 | 312.73 | 26.1% | 20.8% | GO | GO |
| 4 | 15219 | 12552 | 812682 | 47.22 | 76.03 | 83.22 | 24.78 | 113386 | 46.3 | 405.22 | 33.8% | 27.0% | GO | GO |
| 16 | 55371 | 45888 | 3253767 | 204.62 | 190.06 | 241.75 | 74.57 | 132121 | 116.6 | 770.93 | 64.2% | 51.4% | GO | GO |
| 64 | 215979 | 179232 | 13007436 | 728.92 | 814.50 | 962.65 | 315.85 | 185393 | 370.2 | 2257.42 | 188.1% | 150.5% | NO-GO | NO-GO |

### After Milestone 1 Optimizations (load average `13.60, 10.39, 9.64`)

| tx_count | constraints | wit_vars | payload_bytes | zoda_encode_ms | prove_ms_p50 | prove_ms_p95 | verify_ms | proof_bytes | peak_rss_mb | est_total_ms | % of 1200ms | % of 1500ms | verdict@1200 | verdict@1500 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|
| 1 | 5181 | 4218 | 203704 | 2.06 | 15.53 | 16.16 | 5.73 | 98823 | 88.2 | 273.94 | 22.8% | 18.3% | GO | GO |
| 4 | 15219 | 12552 | 812448 | 4.50 | 43.27 | 49.21 | 14.38 | 113162 | 89.3 | 318.09 | 26.5% | 21.2% | GO | GO |
| 16 | 55371 | 45888 | 3256880 | 24.34 | 144.86 | 155.83 | 49.76 | 132845 | 207.1 | 479.93 | 40.0% | 32.0% | GO | GO |
| 64 | 215979 | 179232 | 13019915 | 64.29 | 608.31 | 714.62 | 237.26 | 185187 | 733.0 | 1266.16 | 105.5% | 84.4% | NO-GO | NO-GO |

### Delta (`3e187bf1c` → Milestone 1)
- **`zoda_encode_ms` @ 64 txs (13.0 MiB):** `728.92 ms` → **`64.29 ms`** (**11.3× faster**)
- **`zoda_encode_ms` @ 16 txs (3.25 MiB):** `204.62 ms` → **`24.34 ms`** (**8.4× faster**)
- **`prove_ms_p95` @ 64 txs:** `962.65 ms` → **`714.62 ms`** (**−25.8%**)
- **`verify_ms` @ 64 txs:** `315.85 ms` → **`237.26 ms`** (**−24.9%**)
- **`est_total_ms` @ 64 txs:** `2257.42 ms` → **`1266.16 ms`** (**−991 ms**, **84.4%** of `1500 ms` — **141 ms** above the 75% Go threshold of `1125 ms`)
- **Trade-off note:** Peak RSS increased (`370 MiB` → `733 MiB` at `n=64`) due to `shape_digest` pre-allocation and parallel `A/B/C` working sets; still modest for validator nodes.

### After Milestone A R1CS Prover/Verifier Optimizations (load average `17.10, 13.12, 11.99`)

Applied on top of Milestone 1 (100% bit-identical proofs & `Release128` transcript):
- Branchless constant-time inverse-basis `decompose()` (`OnceLock<[u128; 128]>`) + parallel witness limb packing in `crates/pq/pq-pool/src/r1cs_proof.rs`.
- Char-2 1-mul in-place parallel `eq_table()`, single-pass `ta/tb/tc` satisfaction check (removed redundant `first_unsatisfied()` passes), parallel sumcheck round loop + 4-way concurrent `fold_in_place()`, and 4-chunk parallel `matrix_weights()`.
- Verifier `Cs` skeleton cache keyed by `pq_tx_count` + bounded `(pq_count, total_fees) -> shape_digest` cache in `crates/pq/consensus-simplex/src/block_proof_prover.rs` (via `prove_grinded_with_rate_and_shape` / `verify_with_policy_and_shape`).

| tx_count | constraints | wit_vars | payload_bytes | zoda_encode_ms | prove_ms_p50 | prove_ms_p95 | verify_ms | proof_bytes | peak_rss_mb | est_total_ms | % of 1200ms | % of 1500ms | verdict@1200 | verdict@1500 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|
| 1 | 5181 | 4218 | 202766 | 2.23 | 15.35 | 16.16 | 4.11 | 98173 | 69.6 | 272.50 | 22.7% | 18.2% | GO | GO |
| 4 | 15219 | 12552 | 812231 | 5.41 | 37.56 | 40.29 | 8.31 | 111639 | 78.1 | 304.01 | 25.3% | 20.3% | GO | GO |
| 16 | 55371 | 45888 | 3251846 | 21.50 | 110.28 | 115.63 | 23.47 | 131763 | 203.2 | 410.60 | 34.2% | 27.4% | GO | GO |
| 64 | 215979 | 179232 | 13012291 | 63.00 | 562.53 | 613.17 | 116.30 | 185562 | 738.8 | 1042.47 | 86.9% | 69.5% | NO-GO | GO |

### Cumulative Delta (`3e187bf1c` → Milestone A, `tx_count = 64`)
- **`zoda_encode_ms`:** `728.92 ms` → **`63.00 ms`** (**11.6× faster**)
- **`prove_ms_p95`:** `962.65 ms` → **`613.17 ms`** (**−36.3%**)
- **`verify_ms`:** `315.85 ms` → **`116.30 ms`** (**2.7× faster**)
- **`est_total_ms`:** `2257.42 ms` → **`1042.47 ms`** (**−1,215 ms**, **69.5%** of `1500 ms` — **GO** with `82.5 ms` headroom below the 75% `1125 ms` threshold even under host load `17.1`!)

*(Note: A single-run instrumented profile under load showed `cs.shape_digest()` takes ~98–105 ms on cold uncached shapes while `verify_pcs_total` — including `matrix_weights` at ~10.5 ms and all Ligerito crypto verification — is only ~43 ms.)*

## Go / No-Go Recommendation for Issue #52

- **Async post-finality proving (Issue #51 design): GO for all `tx_count <= 64`.** `AsyncBlockProver` uses a non-blocking 1-slot coalescing worker outside consensus and `app.commit()`, so even `n=64` (~662 ms prove, ~249 ms verify, 368 MiB RSS) has zero impact on finality latency.
- **Synchronous in-slot block-proof gating (Issue #52):**
  - **`tx_count <= 16`: GO** at both `nullify_timeout_ms = 1200` (`622.23 ms <= 900.0 ms`, `51.9%`) and `nullify_timeout_ms = 1500` (`622.23 ms <= 1125.0 ms`, `41.5%`).
  - **`tx_count = 64`: NO-GO** at both `nullify_timeout_ms = 1200` (`1763.16 ms > 900.0 ms`, `146.9%`) and `nullify_timeout_ms = 1500` (`1763.16 ms > 1125.0 ms`, `117.5%`). Both ZODA encoding of the `13.0 MiB` DA payload (`602.32 ms`) and `LigeritoPqBatchV1` proving/verifying (`662.31 ms + 248.53 ms`) consume too much of the slot budget.
- **Recommendation for Issue #52:** Keep block proving **asynchronous/pipelined post-finality** for full 64-tx blocks, OR gate synchronous in-slot proving to `tx_count <= 16` (re-benchmark on an idle host and with reduced per-tx proof sizes via query grinding / higher `log_inv_rate` if larger synchronous batches are required). Any future expansion to recursive proof verification inside the circuit must be re-benchmarked separately before enabling synchronous gating.
