# Simplex BFT & ZODA DA

Consensus in Penumbra v2 is implemented by `penumbra-consensus-simplex`, a
partially synchronous Simplex BFT protocol paired with ZODA erasure-coded data
availability (DA) and stateless hash-based validator votes.

## End-to-End Architecture in One Picture

One matrix encoding drives **both** erasure-coded Data Availability and the
Ligerito post-quantum block proof (the "Accidental Computer" insight): the
leader encodes the block once into a systematic Reed-Solomon codeword over
`GF(2^32)`, commits it to `zoda_root`, and every downstream component —
compact shard-only proposals, async block proofs, consensus votes, post-finality
execution, and cross-chain bridges — binds directly to that single commitment.

```mermaid
flowchart TB
    subgraph S1["1. Mempool & Pre-Verify (2 s slot)"]
        TXS["Clients submit v1 + v2 PQ txs"]
        GOSSIP["TxGossip over PQ4 mesh (ML-KEM-768 + X25519)"]
        PRE["PreverifyCache checks individual Ligerito HVZK proofs off critical path"]
        TXS --> GOSSIP --> PRE
    end

    subgraph S2["2. Leader (view % n) - One Matrix, Two Jobs"]
        PACK["Pack (slot_time_ms, v1_txs, pq_txs) into data matrix X in GF(2^32)^(k x m)"]
        RS["Systematic MDS RS encode: Y = G * X (n rows, k data + parity)"]
        MR["BLAKE3 shard Merkle root -> meta_root"]
        CHK["4 Fiat-Shamir RS check polys Q_0..Q_3 (128-bit soundness) -> zoda_root"]
        PACK --> RS --> MR --> CHK
    end

    subgraph S3["3a. Compact DA Path (PR #49 - ProposeCompact)"]
        SHARD["Unicast peer i only: shard Y_i (1/k size) + ordered tx_ids"]
        HIT["Mempool hit (0 RTT) - assemble locally"]
        PULL["Miss -> bounded RequestProposalTxs (leader / peers)"]
        REC["Timeout -> RequestShard + reconstruct_and_verify_for_config (any k)"]
        SHARD --> HIT
        SHARD --> PULL
        PULL --> REC
    end

    subgraph S4["3b. Block Proof Path (GF(2^32) -> GF(2^128), Release128)"]
        ASYNC["PR #51 Async (default, off critical path): LigeritoPqBatchV1 -> GET /block_proof/:height"]
        AC["PR #52 Critical Path (epoch-gated): ZodaTranscriptBinding (meta_root, Q_0..Q_3, zoda_root)"]
        FB["Timeout or oversize -> fallback to ProposeCompact"]
        AC -.->|"budget exceeded"| FB
    end

    subgraph S5["4. Simplex BFT Consensus (nullify_timeout_ms = 1200..1500 ms)"]
        VSH["Verify shard Y_i ONCE (verify_shard_for_config) + zoda_root binding"]
        HWM1["fsync monotonic HWM"]
        NOT["Broadcast NotarizeVote (368 B WOTS+C)"]
        NQC["Quorum > 2/3 stake Notarize"]
        HWM2["fsync HWM"]
        FIN["Broadcast FinalizeFastVote (144 B preimage)"]
        FQC["Quorum > 2/3 stake Finalize -> INSTANT FINALITY"]
        NUL["Leader slow/offline -> fsync HWM -> NullifyVote (144 B) -> > 2/3 skips to view+1"]
        FAULT["Both Nullify + Finalize in same view -> 144 B slashable NullifyFinalizeFault"]
        VSH --> HWM1 --> NOT --> NQC --> HWM2 --> FIN --> FQC
        HWM1 -.->|"timeout"| NUL
        NUL -.->|"equivocation"| FAULT
        FIN -.->|"equivocation"| FAULT
    end

    subgraph S6["5. Post-Finality Execution, State Roots & Bridges (PR #50)"]
        EXEC["Lockstep v1 App + v2 PqShieldedPool + QMDB atomic WriteBatch"]
        POST["Produces post_app_hash -> returned on commit_ack"]
        NEXT["Anchored as prev_app_hash in Header(h+1).app_state_root"]
        STMT["BlockProofStatement (prev -> post, zoda_root, pq_txs_root)"]
        BR["no_std pq-bridge-verifier (Arbitrum Stylus / PolkaVM)"]
        EXEC --> POST --> NEXT
        POST --> STMT --> BR
    end

    PRE --> PACK
    CHK --> SHARD
    CHK --> ASYNC
    CHK --> AC
    HIT --> VSH
    PULL --> VSH
    REC --> VSH
    AC -->|"zero full-block re-encode"| VSH
    FB --> VSH
    FQC --> EXEC
    FQC --> ASYNC
    NEXT -.->|"next slot"| PACK
```

### 2-Second Slot Timing Budget & Message Sequence

The binding constraint is **not** `slot_ms` (2000 ms), it is
`nullify_timeout_ms - rtt_p99 - peer_verify_ms` (~850-1150 ms): past that
deadline, peers legally cast a `144 B` `NullifyVote` and advance to `view + 1`.

```mermaid
sequenceDiagram
    participant L as "Leader (view % n)"
    participant V as "Validator i"
    participant P as "Peers (k..n)"
    participant W as "Async Prover / Bridge"

    Note over L,P: "Slot opens (t = 0 ms; proposer budget ~850-1150 ms inside 1200-1500 ms nullify_timeout_ms)"
    L->>L: "Encode X -> Y = G*X (GF(2^32)), Q_0..Q_3, zoda_root"
    L->>V: "ProposeCompact (header, slot_time_ms, tx_ids, shard Y_i ~1/k)"
    L->>P: "ProposeCompact (header, slot_time_ms, tx_ids, shard Y_j ~1/k)"
    V->>V: "verify_shard_for_config(Y_i) once"
    alt "tx_id missing from local mempool"
        V->>L: "RequestProposalTxs (bounded)"
        L-->>V: "ProposalTxs (matched by tx_dedup_key)"
    else "leader stalls after 150 ms"
        V->>P: "RequestShard(view, header_digest)"
        P-->>V: "ShardResponse (any k valid -> reconstruct_and_verify_for_config)"
    end
    V->>V: "fsync HWM"
    V->>P: "NotarizeVote (368 B WOTS+C)"
    P->>V: "NotarizeVote (368 B WOTS+C)"
    Note over V,P: "> 2/3 stake Notarize reached"
    V->>V: "fsync HWM"
    V->>P: "FinalizeFastVote (144 B preimage)"
    P->>V: "FinalizeFastVote (144 B preimage)"
    Note over V,P: "> 2/3 stake Finalize -> Instant Finality"
    V->>V: "Execute v1 + v2 + QMDB -> post_app_hash via commit_ack"
    V-->>W: "Finalized block + post_app_hash (off critical path)"
    W->>W: "Prove LigeritoPqBatchV1 (Release128) -> GET /block_proof/:height"
    Note over V,P: "If leader misses nullify_timeout_ms: peers emit 144 B NullifyVote -> view + 1"
```

### Why One Codeword Does Both Jobs

| Object | Math / Construction | Role in Consensus & Proofs |
|---|---|---|
| Data & codeword matrices (`X -> Y = G * X`) | Systematic MDS Reed-Solomon over `GF(2^32)`: `k` data rows plus `n - k` parity rows | DA sends only `1/k` per validator (`ProposeCompact`); any `k` shards reconstruct the block; the same codeword serves as the polynomial commitment witness |
| RS check polynomials (`Q_0..Q_3`) | `4` independent Fiat-Shamir random linear combinations over `GF(2^32)` keyed by `meta_root` | `128-bit` proximity/consistency check in one shard pass (`verify_shard_for_config`) and bound into `zoda_root` (`ZodaTranscriptBinding`) to close codeword-A vs codeword-B gaps |
| Tower lift (`GF(2^32) -> GF(2^128)`) | `{1, x, x^2, x^3}` basis embedding into `BinaryElem128` for Ligerito HVZK (`Release128`) | Reuses `GF(2^32)` field structure directly inside `LigeritoPqBatchV1` and epoch-gated Accidental Computer proofs without switching curves or fields |
| Dual root & statement split (`prev_app_hash -> post_app_hash`) | `SimplexBlockHeader` stays wire-frozen (`penumbra2-simplex-header-v1`); `BlockProofStatement` binds both roots + `zoda_root` + `pq_txs_root` | Keeps `#![no_std]` `pq-bridge-verifier` compatible while giving async provers and critical-path proofs an unambiguous pre/post state transition statement |

## Block Header

A `SimplexBlockHeader` commits to the block position, application state, and DA
payload:

```rust
pub struct SimplexBlockHeader {
    pub height: u64,
    pub view: u64,
    pub parent_hash: Hash32,
    pub app_state_root: Hash32,
    pub zoda_root: Hash32,
    pub da_payload_bytes: u64,
    pub tx_count: u32,
}
```

The block digest is:

$$\mathsf{digest}(H) = \mathsf{BLAKE3}(\text{"penumbra2-simplex-header-v1"},\; \mathsf{postcard}(H))$$

## Vote Formats & Quorums

Consensus uses 2-level per-view Merkle WOTS+C signatures tied to each
validator's active `EpochRegistration`:

| Message | Size | Role |
|---|---:|---|
| `NotarizeVote` | `368 B` | Attests to a valid block digest and verified ZODA DA shard |
| `FinalizeFastVote` | `144 B` | Fast-path finalization commitment (pure preimage + Merkle path) |
| `NullifyVote` | `144 B` | Timeout vote to skip an unresponsive view |
| `NullifyFinalizeFault` | `144 B` | Slashing evidence proving both `NullifyVote` and `FinalizeFastVote` in the same view |

Both notarization and fast finalization certificates require strictly greater
than $\frac{2}{3}$ of total active stake voting uniquely for the same block
digest within the active epoch registration window.

`NotarizeVote` verification is batched across SIMD lanes; `FinalizeFastVote`
verification checks only hash preimages and Merkle inclusion paths.

## Data Availability Ordering Invariant

Every validator verifies its assigned ZODA DA shard against `header.zoda_root`
**before** casting a `NotarizeVote`. Because a notarization certificate
requires $> \frac{2}{3}$ stake, no block can finalize unless its encoded DA
payload is available across honest validators.

## Equivocation Evidence & High-Water Mark

A validator that signs both a `NullifyVote` and a `FinalizeFastVote` for the
same view produces a compact `NullifyFinalizeFault` (`144 B`) verifiable by any
node without interactive challenge.

Before emitting any vote, each validator persists its monotonic signing
high-water mark with `fsync`.

### Consensus Timestamp Binding & HWM Hardening (Wave 3)

- **Wire-compatible timestamp binding:** `SimplexBlockHeader` keeps its exact
  7-field layout (matching `pq-bridge-verifier::SimplexHeader` on PolkaVM and
  Stylus). Replicated P2P consensus binds `slot_time_ms` cryptographically
  inside `da_payload` via `encode_replicated_da_payload(slot_time_ms, &v1_txs,
  &pq_txs)`, committed by `header.zoda_root`.
- **Deterministic timestamp bounds:** Both `handle_propose` and
  `verify_synced_block` enforce
  `expected_slot_time <= slot_time_ms <= expected_slot_time + MAX_CLOCK_SKEW_MS`
  and `slot_time_ms < u64::MAX - 10_000`, where
  `expected_slot_time = max(slot_open_ms(view), last_slot_time_ms + 1)`. This
  blocks both zero-equivocation timestamp forks and clock-poisoning halts.
- **Monotonic HWM floor & stake weights:** `PersistedReplicatedHwm` persists
  both the monotonic `pruned_below_view` floor and stake-weighted
  `voting_powers`, with backwards-compatible V3/V2/V1 decoding via
  `PersistedReplicatedHwm::from_postcard_compat`.
- **Pool state commitment & upgrade compatibility:** Both
  `PqShieldedPool::state_commitment()` and `state_root()` fold
  `recorded_swap_commitments_digest()` plus `compute`, `da_pins`,
  `gov_registry`, and `fee_market` commitments with explicit domain-separated
  option tags (`0u8` absent / `1u8 || hash` present). Boot and migration
  loaders accept verified `legacy_state_commitment_v1` roots during upgrades
  before rolling forward to v2 on the next committed block.
- **Disjoint escrow view space & persisted proxy signers:**
  `ESCROW_VIEW_BIT = 1 << 62` keeps proxy escrow views strictly disjoint from
  the `1 << 63` view ceiling; `proxy_signers_state.postcard` persists the
  CSPRNG proxy master secret, 128-aligned `proxy_view`, and signer seeds with
  arch-correct `O_NOFOLLOW` / `0600` / parent-dir `fsync` before signing.
- **Compact-proposal anti-equivocation & canonical IBC proposer:**
  `handle_propose` enforces `seen_compact_digest_by_view`, and
  `SimplexTendermintBridge` selects `07-tendermint` proposers from the
  canonically sorted `validator_set.validators()` (preserving `slot_index`
  order on checkpoint reload) so `CanonicalVote` hashes remain identical
  across restarts.
- **Transport & mempool bounds:** `pq_transport.rs` enforces exact minimal
  bucket padding on receive; replicated P2P enforces
  `MAX_CONCURRENT_CONNS_PER_PEER = 2`, shared per-peer rate limiting, bounded
  internal channels, closed-waiter pruning, and strict per-tx/per-kind mempool
  byte caps (`MAX_SINGLE_TX_BYTES = 1 MiB`, `MAX_MEMPOOL_BYTES_PER_KIND = 16 MiB`).
- **Pre-allocation & I/O safety:** `verify_simplex_finality` and
  `verify_bonsai_quorum` reject oversized vote arrays before allocating; QMDB
  logs append single contiguous frames, call `sync_data()` on commit, truncate
  torn tails on open, and write ZODA shards via atomic temp-file + `sync_all` +
  `rename`.

## State Commitment

Application state updates are serialized canonically (using deterministic
`BTreeSet` ordering) and committed to the Cnidarium Jellyfish Merkle Tree (JMT)
in a single atomic `WriteBatch`, producing the `app_state_root` recorded in the
header.

To keep block commits fast and prevent historical multi-megabyte snapshot bloat
in RocksDB:

- **Verifiable JMT keys (48 bytes/block):** `pq_pool/state_root`,
  `pq_pool/note_count`, and `pq_pool/epoch` are committed via verifiable JMT
  writes (`put_raw`), cryptographically binding the shielded pool state into
  `Header.app_hash`.
- **Nonverifiable atomic snapshots (in-place overwrite):** `pq_pool/snapshot`,
  `pq_pool/compute_snapshot`, and `pq_pool/da_pins_snapshot` are written inside
  the **exact same atomic RocksDB `WriteBatch`** using `nonverifiable_put_raw`,
  eliminating per-block JMT merklization of the full serialized pool while
  preserving crash-atomicity. On restart, `pd` reads the nonverifiable key
  (falling back to legacy verifiable `get_raw` keys for older data directories)
  and verifies `restored.state_commitment() == pq_pool/state_root` before
  accepting state.
- **Async sidecar persistence:** Legacy sidecar postcard files
  (`compute_market.postcard`, `pq_pool_state.postcard`) are flushed on a
  dedicated FIFO background thread so redundant disk `fsync` calls do not sit on
  the block finality reply path.

## Compact Shard-Only Proposals (#49)

Full-payload proposals multiply leader egress by $n - 1$ whenever validators
already hold most transactions in their mempool. With opt-in compact proposals
(`--compact-proposals` / `PENUMBRA_COMPACT_PROPOSALS`, default `false` for
rolling upgrades), the leader unicasts only each peer's assigned ZODA shard
($\sim 1/k$ of the block) plus ordered transaction IDs.

- **Append-only wire variants:** `ProposeCompact`, `RequestProposalTxs`,
  `ProposalTxs`, `RequestShard`, and `ShardResponse` are appended at the end of
  `ReplicatedWireMsg` and `P2pMessage`, preserving all existing `postcard` enum
  discriminants while leaving `SimplexBlockHeader` unchanged.
- **Mempool-diff pull & shard recovery:** Validators assemble blocks locally on
  mempool hits (`0 RTT`). On misses, they issue bounded `RequestProposalTxs`
  pulls (served from mempools and bounded recent-tx caches, matched by
  `tx_dedup_key`, under per-peer rate limits). If the leader stalls past
  `150 ms`, peers escalate to `RequestShard` / `ShardResponse` and recover the
  payload via `reconstruct_and_verify_for_config`, enforcing the expected
  $(k, n)$ ZODA parameters and rejecting mismatched shards.
- **Single-pass DA binding:** Validators verify their assigned shard once
  (`verify_shard_for_config`), bind the assembled payload against
  `header.zoda_root`, and `fsync` the monotonic HWM strictly before calling
  `sign_notarize_verified_header` to emit a `NotarizeVote`. Bandwidth and pull
  activity are exported via `CompactProposalMetrics`.

## Unified `app_state_root` Semantics & Block-Proof Sidecar (#50)

To keep `SimplexBlockHeader` wire-frozen (`penumbra2-simplex-header-v1`) while
giving provers and cross-chain bridges an unambiguous state transition statement,
pre- and post-execution roots are separated between the header and a versioned
sidecar (`crates/pq/consensus-simplex/src/block_proof.rs`):

- **Pre-execution header root (`replicated.rs`):**
  `SimplexBlockHeader.app_state_root` commits the pre-execution `prev_app_hash`
  (i.e. `JMT(H - 1)`). Once post-finality execution commits the atomic RocksDB
  `WriteBatch`, it surfaces the resulting `post_app_hash` on `commit_ack`.
- **Versioned sidecar statement (`BlockProofStatement`):** Binds 14 fields in
  exact order — `chain_id_hash`, `height`, `view`, `parent_hash`,
  `header_digest`, `zoda_root`, `slot_time_ms`, `prev_app_hash`,
  `post_app_hash`, `v1_tx_count`, `pq_tx_count`, `v1_txs_root`, `pq_txs_root`,
  and `proof_kind` — under domain tag `penumbra2-block-proof-stmt-v1`.
  `v1_txs_root` and `pq_txs_root` use length-prefixed, order-sensitive BLAKE3
  commitments (`tx_list_root`), so `[]`, `[b""]`, `[a, b]`, and `[b, a]` hash
  distinctly.
- **Bounded envelope & proof kinds:** `BlockProofEnvelope` pairs a
  `BlockProofStatement` with raw `proof_bytes` capped at
  `MAX_BLOCK_PROOF_BYTES` (`1 MiB`, plus a `4096 B` pre-decode envelope margin
  in `from_bytes_bounded`) and versioned `BlockProofKind` (`None`,
  `LigeritoPqBatchV1`, `LigeritoFullBlockV1`).
- **`#![no_std]` bridge parity:** `BlockProofKind`, `BlockProofStatement`,
  `BlockProofEnvelope`, and `decode_block_proof_envelope_bytes` are mirrored
  field-for-field in `crates/pq/pq-bridge-verifier/src/consensus.rs` for
  Arbitrum Stylus and Polkadot Asset Hub (PolkaVM) verifiers.

## Async Post-Finality Block Prover & Milestone 1 Benchmarks (#51)

When enabled via `--block-prover` / `PENUMBRA_BLOCK_PROVER` (default `false`),
`AsyncBlockProver` runs a non-blocking, single-slot coalescing worker outside
both consensus and `app.commit()` so block proving adds zero finality latency.

- **Circuit & policy:** `LigeritoPqBatchV1Backend` proves under
  `ligerito::AdmissionPolicy::Release128` (`log_inv_rate = 3`,
  `grind_bits = 0`, `queries = 155`). It proves a Vision-4 hash-chain batch
  commitment over `statement_digest`, `zoda_root`, `prev_app_hash`,
  `post_app_hash`, `pq_txs_root`, and every PQ tx slot (capped at
  `MAX_BLOCK_PQ_TXS = 64`), per-transaction 64-bit carry-checked balance
  accounting (`outflow + fee == inflow`), a 72-bit block `total_fees` sum, and
  Fiat-Shamir transcript binding (`penumbra2-block-proof-ctx-v1`). It does
  **not** recursively verify individual tx R1CS/Groth16 proofs, DEX batch
  clearing, or QMDB updates inside the circuit.
- **Read-only serving:** Finished envelopes are kept in `BlockProofStore`
  (`DEFAULT_RETAIN_BLOCKS = 256`) and exposed via read-only
  `GET /block_proof/:height` and `GET /block_proof/latest`.

### Milestone 1 `--release` Benchmark (`atomman`, Ryzen 9 7945HX, `ZodaConfig::validators_7()`)

Measured via `cargo run --release -p penumbra-pq-bench -- --block-proof` using
real `PqTransaction`s (1 spend, 1 output, `Release128`, 1 warmup + 5 timed
iterations). Estimated critical-path total is
`est_total_ms = zoda_encode_ms + prove_ms_p95 + 250.0 + verify_ms`; the Go
threshold is `<= 0.75 * nullify_timeout_ms` (`900.0 ms` @ `1200 ms`;
`1125.0 ms` @ `1500 ms`). Full tables (including the earlier PR #51 run at
`602.32 ms` ZODA / `1763.16 ms` est. total for `n = 64`) live in
`docs/benchmarks/zoda-block-proof-bench.md`.

Milestone 1 optimizations (100% bit-identical protocol and proofs) tiled ZODA
parity/check-poly generation and shard verification (`zoda.rs`), pre-allocated
`shape_digest` with a `c == 1` fast path (`r1cs.rs`), and added 3-thread
`A/B/C` parallelism plus parallel `linear_claims` (`r1cs_proof.rs`):

| Cohort | `tx_count` | `payload_bytes` | `zoda_encode_ms` | `prove_ms_p50` | `prove_ms_p95` | `verify_ms` | `proof_bytes` | `peak_rss_mb` | `est_total_ms` | `% of 1200ms` | `% of 1500ms` | Verdict @ 1500 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| Baseline (`3e187bf1c`) | 1 | 204,186 | 13.48 | 35.08 | 40.42 | 8.84 | 98,701 | 45.4 | 312.73 | 26.1% | 20.8% | GO |
| Baseline (`3e187bf1c`) | 4 | 812,682 | 47.22 | 76.03 | 83.22 | 24.78 | 113,386 | 46.3 | 405.22 | 33.8% | 27.0% | GO |
| Baseline (`3e187bf1c`) | 16 | 3,253,767 | 204.62 | 190.06 | 241.75 | 74.57 | 132,121 | 116.6 | 770.93 | 64.2% | 51.4% | GO |
| Baseline (`3e187bf1c`) | 64 | 13,007,436 | 728.92 | 814.50 | 962.65 | 315.85 | 185,393 | 370.2 | 2,257.42 | 188.1% | 150.5% | NO-GO |
| **Milestone 1** | 1 | 203,704 | **2.06** | 15.53 | 16.16 | 5.73 | 98,823 | 88.2 | **273.94** | 22.8% | 18.3% | **GO** |
| **Milestone 1** | 4 | 812,448 | **4.50** | 43.27 | 49.21 | 14.38 | 113,162 | 89.3 | **318.09** | 26.5% | 21.2% | **GO** |
| **Milestone 1** | 16 | 3,256,880 | **24.34** | 144.86 | 155.83 | 49.76 | 132,845 | 207.1 | **479.93** | 40.0% | 32.0% | **GO** |
| **Milestone 1** | 64 | 13,019,915 | **64.29** | 608.31 | 714.62 | 237.26 | 185,187 | 733.0 | **1,266.16** | 105.5% | 84.4% | **NO-GO** |

Key deltas (`3e187bf1c` → Milestone 1): `zoda_encode_ms` @ `n = 64` dropped
`728.92 → 64.29 ms` (**11.3× faster**); `prove_ms_p95` @ `n = 64` dropped
`962.65 → 714.62 ms` (**−25.8%**); `verify_ms` @ `n = 64` dropped
`315.85 → 237.26 ms` (**−24.9%**); `est_total_ms` is **`479.93 ms` @ `n = 16`
(GO)** and **`1,266.16 ms` @ `n = 64` (84.4% of `1500 ms`, `141 ms` above the
75% Go threshold of `1,125 ms`)**. Peak RSS rose (`370.2 → 733.0 MiB` at
`n = 64`) due to pre-allocation and parallel `A/B/C` working sets.

### Milestone A `--release` Benchmark (`9f2472934` — `tx_count = 64` GO @ `1500 ms`)

Adding branchless constant-time inverse-basis `decompose()`, parallel witness
limb packing, char-2 1-mul parallel `eq_table()`, single-pass `ta/tb/tc`
satisfaction checking, parallel sumcheck + 4-way concurrent fold, 4-chunk
parallel `matrix_weights()`, verifier `Cs` skeleton caching, and bounded
`(pq_count, total_fees) -> shape_digest` caching (`atomman`, load
`17.10, 13.12, 11.99`, 100% bit-identical proofs & `Release128` transcript):

| `tx_count` | `zoda_encode_ms` | `prove_ms_p50` | `prove_ms_p95` | `verify_ms` | `proof_bytes` | `peak_rss_mb` | `est_total_ms` | `% of 1200ms` | `% of 1500ms` | `verdict@1500` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 1 | **2.23** | 15.35 | **16.16** | **4.11** | 98,173 | 69.6 | **272.50** | 22.7% | 18.2% | **GO** |
| 4 | **5.41** | 37.56 | **40.29** | **8.31** | 111,639 | 78.1 | **304.01** | 25.3% | 20.3% | **GO** |
| 16 | **21.50** | 110.28 | **115.63** | **23.47** | 131,763 | 203.2 | **410.60** | 34.2% | 27.4% | **GO** |
| 64 | **63.00** | 562.53 | **613.17** | **116.30** | 185,562 | 738.8 | **1,042.47** | 86.9% | **69.5%** | **GO** |

Cumulative delta (`3e187bf1c` → `9f2472934` @ `n = 64`): `zoda_encode_ms`
`728.92 → 63.00 ms` (**11.6×**), `prove_ms_p95` `962.65 → 613.17 ms`
(**−36.3%**), `verify_ms` `315.85 → 116.30 ms` (**2.7×**), and `est_total_ms`
`2,257.42 → 1,042.47 ms` (**−1,215 ms**, **GO** @ `1500 ms` with `82.5 ms`
headroom below the `1,125 ms` 75% threshold).

## Epoch-Gated Accidental Computer Critical-Path Mode (#52)

`ReplicatedWireMsg::ProposeAccidentalComputer` (appended after existing wire
tags to preserve `postcard` compatibility) wires the critical-path Accidental
Computer flow (`crates/pq/consensus-simplex/src/accidental_computer.rs`,
`docs/design/accidental-computer-soundness.md`) without changing
`SimplexBlockHeader`.

- **Deterministic epoch gating:** Activation is governed solely by
  `AccidentalComputerEpochConfig { activation_epoch, prove_budget_ms, max_pq_txs }`
  (never per-node env flags). Default is `activation_epoch: None` and
  `prove_budget_ms: 800`. All validators switch on the same epoch boundary.
- **Triple-layer codeword & chain binding:** After
  `verify_shard_for_config`, validators derive `ZodaTranscriptBinding`
  (`k, n, original_len, merkle_root, meta_root, check_polys_digest, zoda_root`)
  and enforce structural equality with `proof.zoda_binding`, domain-separated
  Fiat-Shamir context (`penumbra2-accidental-computer-v1`), and Vision-4
  in-circuit linkage — closing codeword-A vs codeword-B swaps.
  `handle_propose_accidental_computer` also asserts
  `proof.statement.chain_id_hash == self.chain_id_hash`.
- **Ordered tx-ID & `state_diff_root` sidecar binding:** Before accepting the
  fast path or skipping DA re-encoding, validators recompute
  `state_diff_root(build_ac_state_diff_bytes(...))` over
  `(height, view, zoda_root, v1_tx_ids, pq_tx_ids)` and require equality with
  `proof.statement.state_diff_root`, then verify any attached
  `state_diff_bytes` sidecar (`<= MAX_SINGLE_TX_BYTES`). This prevents a
  Byzantine leader from stripping `state_diff_bytes: None` and swapping forged
  tx IDs when `skip_da_reencode == true`.
- **Provisional `ac_pending_post_app_hash`:** Because `replicated.rs` proposes
  before `pd simplex-start` executes the block, `lead_proposal` currently binds
  a deterministic pre-execution commitment
  `ac_pending_post_app_hash(prev_app_hash, zoda_root, slot_time_ms, state_diff_root)`.
  Once full in-circuit execution proving lands, this slot will bind the proved
  post-execution JMT root directly.
- **Graceful fallback to compact proposals:** `decide_propose_mode` returns
  `FallbackCompact` (incrementing `AccidentalComputerMetrics::ac_fallbacks`)
  whenever the epoch is inactive, `pq_tx_count > max_pq_txs`, proving fails, or
  `elapsed_ms >= prove_budget_ms`. Missing tx bodies reuse bounded
  `RequestProposalTxs` / `ProposalTxs` pulls with `skip_da_reencode: true`.
- **Current Go/No-Go status (`9f2472934` + `99d9e3d52`):**
  - Async post-finality proving (#51) is **GO** for all `tx_count <= 64`.
  - Critical-path Accidental Computer mode (#52) now unifies
    `ZodaTranscriptBinding` with real `LigeritoPqBatchV1` balance/fee/Vision-4
    batch proving (`prove_accidental_computer_with_pq_txs`, statement tag
    `penumbra2-ac-statement-v2` committing `pq_tx_count`, `pq_txs_root`,
    `batch_vision_root`, and `total_fees`) inside one `Release128` proof, and
    **passes GO at `nullify_timeout_ms = 1500 ms` up to `tx_count = 64`
    (`1,042.47 ms`, 69.5%)**. Only the active slot leader proves inside
    `lead_proposal()`; the other `n - 1` validators only verify.
  - Default remains `activation_epoch: None` until governance schedules an
    epoch boundary. Burst blocks exceeding `max_pq_txs` (e.g. `256 tx/blk` /
    `105+ TPS` on EPYC) fall back immediately (`0 ms` prove attempt) to `#49`
    compact proposals. Zero-copy shared Merkle tree (`ligero_commit` SHA-256
    non-systematic vs ZODA BLAKE3 systematic) awaits upstream
    `ligerito v0.11+`, and full recursive tx/DEX/QMDB zkVM execution proving
    remains a separate v3 milestone.

## Formal Verification Coverage

- **Lean 4 proofs (`fv/PenumbraV2/`):** All **39 Lean 4 modules** (`41` Lake
  build jobs) compile with zero `sorry`s and standard axioms only (`propext`,
  `Classical.choice`, `Quot.sound`), verified by **326 `#print axioms` checks**
  in `fv/PenumbraV2/AxiomCheck.lean`. Core Simplex BFT and replicated PQ
  transport invariants live in `fv/PenumbraV2/SimplexBft.lean` (stake-weighted
  `> 2/3` quorum intersection) and `fv/PenumbraV2/TransportAndReplicated.lean`
  (PQ3 transcript binding, strictly monotonic nonces, fail-closed HWM
  anti-equivocation, leader-only proposals, commit-requires-NQC+FQC, bounded
  epoch-announce window). Accidental Computer mode invariants
  (`ZodaTranscriptBinding` soundness, `chain_id_hash` / `state_diff_root`
  binding, and epoch-gated fallback) are proved in
  `fv/PenumbraV2/AccidentalComputer.lean`, alongside perps funding conservation
  (`PerpsSolvency.lean`), turnstile backing (`PoolTurnstile.lean`), and bridge
  period-advance guards (`EthArbBridge.lean`).
- **Rust exhaustive & property tests
  (`crates/pq/consensus-simplex/tests/formal_verification.rs`):** Exhaustive
  BFS exploration of replicated HWM anti-equivocation and pruning-floor
  monotonicity; quorum-intersection checks for `n = 4, 7, 10`; weighted
  Bonsai subset quorum equivalence against the script evaluator; and
  single-payout / atomic light-client header update checks.

## Block Caps, Execution Pipeline & Measured Performance

### Protocol Block Caps & Congestion Handling

Under Simplex BFT (`> 2/3` stake quorum), the chain advances at the pace of
the 67th-percentile validator by voting power. Without a block cap, a sudden
transaction spike could push block execution past `nullify_timeout_ms`, causing
validators to broadcast `NullifyVote` and repeatedly skip views.

To ensure excess load spills cleanly into subsequent blocks, both
`lead_proposal` (replicated P2P mode) and the standalone block driver enforce
conservative low-resource defaults that can be raised cleanly via configuration:

| Parameter | Default | Env Override | Purpose |
|---|---:|---|---|
| `MAX_BLOCK_PQ_TXS` | **`64`** (`32 TPS` @ 2 s slot) | `PENUMBRA_MAX_BLOCK_PQ_TXS` (`1..=1024`) | Max PQ transactions admitted per block |
| `MAX_BLOCK_PQ_BYTES` | **`8 MiB`** | `PENUMBRA_MAX_BLOCK_PQ_BYTES` (`512 KiB..=32 MiB`) | Max total PQ transaction bytes per block |

Overflow transactions remain queued (`pq_mempool` / `pq_overflow`) and roll
into the next block instead of triggering view nullification. Both active caps
are surfaced directly on `/status` (`max_block_pq_txs`, `max_block_pq_bytes`).

### Execution & DA Pipeline Optimizations

1. **`CheckTx` mempool pre-verification cache (`PreverifyCache`):**
   `handle_pq_submit_tx` verifies each incoming Ligerito HVZK proof
   continuously across the 2 s slot (`spawn_blocking`), rejecting forged or
   invalid proofs at the HTTP edge and caching decoded `(tx, metrics)` (bounded
   FIFO, `4096` entries). At block execution, cache hits valid for the current
   `(valid_anchors, min_security_profile)` skip re-verification (`verify_cache_hits`);
   any cache misses fall back to parallel `std::thread::scope` verification.
2. **Batched parallel `PqStateTree` hashing (`recompute_range`):**
   Transactions within a block append leaves via `push_leaf_deferred` and run
   `flush_deferred_state_tree` once at block end, hashing only unique dirty
   Vision-4 parent nodes bottom-up (in parallel across cores when a level has
   `>= 16` dirty parents) and recording **one** end-of-block anchor root so
   intra-block roots never evict `MAX_VALID_ANCHORS`.
3. **Bounded `select_layout` cache:**
   `r1cs_proof.rs` memoizes `(n_wit, m, queries, grind_bits) -> (log_size, VerifierConfig, ZkLayout)`
   (bounded to `4096` entries) to avoid rebuilding Ligerito verifier config
   tables on every transaction.
4. **Parallel ZODA DA encoding:**
   For large blocks (`shard_words >= 4096`), `encode_block_da` parallelizes
   parity shard computation across both shards and column chunks as well as
   BLAKE3 shard-leaf hashing, producing a bit-for-bit identical `zoda_root`.

### Measured Testnet Benchmarks (`bkk07` EPYC, Real `~99.5 KB` Ligerito HVZK Proofs, 2 s Slot)

All benchmarks used real shielded PQ transactions generated on `bkk07` `CT 977`
(64 EPYC cores) via `p2-arena tps-ramp` targeting live `CT 1120`
(`penumbra2-testnet`, **single-host simulated 7-validator Simplex BFT + ZODA
`k=3, n=7`** with zero cross-host network RTT or PQ4 transport overhead),
funded via real `penumbra-1 → penumbra-2` consensus migration with zero
privileged mints.

| Configuration | Cores | Workload | Peak `tx/blk` | Sustained TPS | `verify_par_ms` | `commit + flush` | `jmt_commit_ms` | `zoda_bft_ms` | `block_ms` avg/max | Slot Util |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Dec 14 serial `pd` | 8 | DEX LP | 32 | `14.23` | `~1,700 ms` | — | — | — | `1,535 ms` | `76.8%` |
| Dec 20 parallel `pq_batch` | 8 | DEX LP | 96 | `29.19` | `601–649 ms` | `641–667 ms` | — | — | `1,420 / 1,678 ms` | `83.9%` |
| + Batched `PqStateTree` + layout cache | 8 | DEX LP | 128 | `30.85` | `900–1,112 ms` | `15.9 ms` | — | — | `1,848 / 2,318 ms` | `115.9%` |
| + Parallel ZODA + 32 vCPUs | 32 | DEX LP | 192 | `55.39`* | `347–377 ms` | `18.5–19.7 ms` | `308–893 ms` | `186–195 ms` | `1,462 / 1,905 ms` | `95.3%` |
| **Default cap (`64 tx / 8 MiB`) + CheckTx + nonverifiable snapshot** | 32 | Transfer | **64** | **`31.37`** | **`12.3 ms`** (`64/64` hits) | **`8.6–9.1 ms`** | **`16–20 ms`** | **`63–68 ms`** | **`117.6 / 143.3 ms`** | **`7.2%`** |
| Raised cap (`256 tx / 32 MiB`) + CheckTx + nonverifiable snapshot | 32 | Transfer | **256** | **`105.69`** | **`49.5 ms`** (`256/256` hits) | **`15.2 ms`** | **`19–29 ms`** | **`244–271 ms`** | **`366.1 / 394.9 ms`** | **`19.7%`** |

*\*The un-staggered DEX LP run hit alternating empty blocks (workers waited for block N, then proved for ~750 ms and landed in N+2). With staggered waves, the pure transfer ramp filled every block cleanly with **0 errors across 2,145 transactions** at `105.69 TPS` sustained (`128 tx/s` peak block rate).*

Note that `128`-worker load against the default `64 tx/blk` cap held
`PeakTx/Bk = 64` cleanly (`171.5 / 415.5 ms`), demonstrating spillover into
subsequent blocks instead of view nullification.

### Validator Sizing, State Growth & Mainnet Scaling Notes

- **Proving vs. verification asymmetry:** Client-side proving (`~150–300 ms` per
  tx) scales embarrassingly across users/agents. Shared consensus throughput is
  governed by **validator verification CPU** (`~50 ms` CPU-time per Ligerito
  proof across the slot) plus **ZODA DA bandwidth** (`~100 KB/tx` raw, ~2× with
  erasure coding).
- **Validator hardware floor:**
  - At the conservative **`64 tx / 8 MiB`** default (`32 TPS`, ~2×–5× faster than
    `penumbra-1`'s `~6–10 TPS` on 5 s blocks), small **4–8 vCPU / 100 Mbps**
    validators comfortably keep up with the full slot.
  - Raising caps to **`100+ TPS`** (`256 tx / 32 MiB` per 2 s slot) requires
    roughly **16–32 modern cores**, **~200+ Mbps symmetric bandwidth**, and
    NVMe storage across `> 2/3` of stake.
- **State growth & remaining mainnet roadmap items:**
  - **ZODA DA & proofs:** Prunable after DA retention (`~864 GB/day` raw at
    100 TPS sustained; never kept in live consensus RAM).
  - **State tree depth:** `PqStateTree` uses **`TREE_DEPTH = 32`**
    (`4.29B` leaves, upgraded from the earlier depth-24 testnet tree).
  - **Nullifier set:** `spent_canonical_nullifiers` currently grows linearly
    with spent notes until `v2.1` introduces disk-backed **NOMT** storage and
    recursive cross-epoch Tachyon non-membership proofs (`O(1 epoch)` active
    validator state). See [Protocol Roadmap (v2.0 → v2.1+)](../v2/roadmap.md).
  - **Epoch rollover:** `PENUMBRA_PQ_EPOCH_BLOCKS` defaults to **`1800` blocks
    (~1 h @ 2 s)** (vs. `penumbra-1`'s `17,280`-block / ~24 h epoch) and can be
    lowered only for targeted pruning drills. Mainnet uses multi-hour to 24 h
    epochs so rollover boundary drops are negligible.
