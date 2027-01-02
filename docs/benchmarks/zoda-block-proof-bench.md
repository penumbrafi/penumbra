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

## Go / No-Go Recommendation for Issue #52

- **Async post-finality proving (Issue #51 design): GO for all `tx_count <= 64`.** `AsyncBlockProver` uses a non-blocking 1-slot coalescing worker outside consensus and `app.commit()`, so even `n=64` (~662 ms prove, ~249 ms verify, 368 MiB RSS) has zero impact on finality latency.
- **Synchronous in-slot block-proof gating (Issue #52):**
  - **`tx_count <= 16`: GO** at both `nullify_timeout_ms = 1200` (`622.23 ms <= 900.0 ms`, `51.9%`) and `nullify_timeout_ms = 1500` (`622.23 ms <= 1125.0 ms`, `41.5%`).
  - **`tx_count = 64`: NO-GO** at both `nullify_timeout_ms = 1200` (`1763.16 ms > 900.0 ms`, `146.9%`) and `nullify_timeout_ms = 1500` (`1763.16 ms > 1125.0 ms`, `117.5%`). Both ZODA encoding of the `13.0 MiB` DA payload (`602.32 ms`) and `LigeritoPqBatchV1` proving/verifying (`662.31 ms + 248.53 ms`) consume too much of the slot budget.
- **Recommendation for Issue #52:** Keep block proving **asynchronous/pipelined post-finality** for full 64-tx blocks, OR gate synchronous in-slot proving to `tx_count <= 16` (re-benchmark on an idle host and with reduced per-tx proof sizes via query grinding / higher `log_inv_rate` if larger synchronous batches are required). Any future expansion to recursive proof verification inside the circuit must be re-benchmarked separately before enabling synchronous gating.
