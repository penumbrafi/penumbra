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
- **DA pin commitment:** `DaPinRegistry::commitment()` is folded into
  `PqShieldedPool::state_commitment()` and `state_root()` without changing
  `PqShieldedPool`'s postcard layout.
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
