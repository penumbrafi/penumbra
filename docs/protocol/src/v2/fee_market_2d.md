# 2D Dynamic Fee Market (`prove_slots` × `da_kib`)

Penumbra v2 replaces static 1D fee pricing with a minimal, consensus-deterministic
**2-dimensional dynamic EIP-1559 fee market** over the two genuinely independent
physical bottlenecks measured in the `1500 ms` Simplex nullify window:

| Dimension | Physical Bottleneck | Dominant Consumer | Default Target / Max |
| :--- | :--- | :--- | :--- |
| **`prove_slots`** | Active-leader Ligerito AC proving + peer verify | L1 PQ swaps, transfers, small txs | `32` / `64` slots per block |
| **`da_kib`** | ZODA RS encoding + shard bandwidth + archival bytes | Rollup `SubmitBlock`, large memos | `4 MiB` / `8 MiB` per block |

## Decoupled 2D Fee Controller

```mermaid
flowchart TB
    BLK["Executed Block Resource Usage"] --> P["prove_slots (Target 32 / Max 64)"]
    BLK --> D["da_kib (Target 4 MiB / Max 8 MiB)"]
    P --> BP["Independent Prove Base Fee Update"]
    D --> BD["Independent DA Base Fee Update"]
    BP --> TIERS["Discrete Mempool Fee Tiers (Low / Med / High)"]
    BD --> TIERS
```

## Why 2D Dynamic Fees (and Not Bulk Coretime)

- **Shared, bursty workload:** L1 PQ DEX trading and activity-gated Syndicate rollups
  (such as `stitches-rsi`, which only settle when jobs occur or every ~3 blocks) share
  the same flexible block capacity. Polkadot-style 28-day bulk core leases would either
  leave slots idle or leak a deterministic on-chain schedule that reduces shielded privacy.
- **Resource decoupling:** With a single 1D gas price, a DA-heavy rollup blob spikes fees
  for tiny DEX swaps while the prover is half-idle (and vice versa). Independent pricing
  tracks each bottleneck directly without cross-contamination.
- **Self-regulating rollups:** When L1 DEX demand pushes `prove_slot_price_um` upward,
  activity-gated rollups naturally batch more L2 transitions per `SubmitBlock` to amortize
  a single proving slot. During quiet periods, prices decay back to the governance floor.

## Integer Update Rule

All consensus pricing uses pure `u64`/`u128` integer arithmetic (`crates/pq/pq-pool/src/fee_market.rs`,
zero floating point). On every finalized block, each axis updates independently with burst
usage clamped at `4 * max_cap` (bounding compact-fallback overflow spikes):

```text
used_clamped = min(used, 4 * max_cap)
if used_clamped > target:
    delta = max(floor(cur * (used_clamped - target) / (target * denom)), 1)
    next  = clamp(cur + delta, min_price, max_price)
elif used_clamped < target:
    raw   = floor(cur * (target - used_clamped) / (target * denom))
    delta = 1 if (raw == 0 and cur > min_price) else raw
    next  = clamp(cur - delta, min_price, max_price)
else:
    next  = cur
```

### Default Mainnet Parameters (`FeeMarket2dConfig::mainnet_default`)

| Parameter | Default | Safety Bounds |
| :--- | :--- | :--- |
| `target_prove_slots` / `max_prove_slots` | `32` / `64` | `1..=max_prove_slots` / `1..=1024` |
| `target_da_bytes` / `max_da_bytes` | `4 MiB` / `8 MiB` | `1024..=max_da_bytes` / `1024..=64 MiB` |
| `min_prove_slot_price_um` / `max_prove_slot_price_um` | `1_000` / `100_000_000` uUM | `1 <= min <= max` |
| `min_da_kib_price_um` / `max_da_kib_price_um` | `100` / `10_000_000` uUM | `1 <= min <= max` |
| `max_change_denom` | `8` (±12.5% at 2× target) | `4..=64` |

## Base Fee Burn & Privacy-Preserving `PqFeeTier`s

```text
base_fee_um(slots, bytes) = slots * prove_slot_price_um + ceil(bytes / 1024) * da_kib_price_um
quote_fee_um(slots, bytes, tier) = ceil(base_fee_um * tier_multiplier / 100)
```

Base fees are accounted into `total_fees_burned_um` (preventing block-stuffing fee pumps
by the active slot leader). Priority tips are quantized to three discrete buckets so
wallets never emit unique fee fingerprints:

| `PqFeeTier` | Multiplier |
| :--- | :--- |
| `Low` | `1.00×` (`100%`) |
| `Medium` | `1.10×` (`110%`) |
| `High` | `1.25×` (`125%`) |

## Activation & Persistence

- Disabled by default (`FeeMarket2dConfig::default().enabled == false`, `commitment() == None`)
  so devnet and legacy `PqShieldedPool::state_commitment()` digests remain byte-identical.
- Opt-in on fresh nodes via `PENUMBRA_FEE_MARKET_2D=1`.
- Persisted atomically in Cnidarium JMT under `pq_pool/fee_market_snapshot` (JSON), keeping
  the positional postcard layout of `pq_pool/snapshot` untouched.

## Mempool Discrete-Tier Selection

During `lead_proposal`, PQ mempool batch selection delegates to the pure, deterministic
helper `select_pq_mempool_batch` in `crates/pq/consensus-simplex/src/replicated.rs`:

- **Legacy pass-through:** When `fee_market` is `None` or `config.enabled == false`,
  candidates are selected in exact legacy FIFO order.
- **Enabled mode (`fee_market.config.enabled == true`):**
  - Candidates are bucketed into the three discrete `PqFeeTier` queues (`High`, `Medium`,
    `Low`) via `FeeMarket2dState::check_tx_fee`.
  - Strict FIFO insertion order is preserved **within** each tier; raw fee amounts are
    never used for intra-tier sorting so wallets never leak unique bid fingerprints.
  - Non-`P2RL` entries that fail to decode as `PqTransaction` or pay below the current 2D
    base fee are skipped/dropped.
  - `P2RL` (`ROLLUP_CONSENSUS_TX_MAGIC`) rollup consensus envelopes are **not** decoded as
    `PqTransaction` and are routed directly into the `Medium` tier so normal rollups are
    neither starved behind `Low` spam nor able to outrank `High` fee emergencies.
  - Buckets drain in order `High` → `Medium` → `Low` while enforcing `max_pq_txs`,
    `max_pq_bytes`, and `max_combined_bytes` (preserving the single-oversize-tx skip rule).

## HTTP Inspection (`GET /fee_market`)

Returns live pricing, utilization, cumulative burned fees, active config, and reference
quotes for `swap_4kib` (1 slot, 4 KiB) and `rollup_64kib` (1 slot, 64 KiB) across all three
`PqFeeTier` buckets.

## Future Optional Phase-2 Add-On

If multiple high-frequency Syndicate rollups later require hard inclusion SLAs during extreme
DEX spikes, Penumbra can carve out a small work-conserving reserved lane (≤25% of slots) sold
per epoch via a descending Dutch auction — spilling any unused reserved slot back into the
spot 2D fee pool each block.

## Formal Verification (`fv/PenumbraV2/FeeMarket2d.lean`)

All theorems depend only on standard Lean 4 axioms (`propext`, `Classical.choice`, `Quot.sound`):

- `stepAxisPrice_ge_min` / `stepAxisPrice_le_max` — price always stays within `[minPrice, maxPrice]`.
- `stepAxisPrice_monotone_up` / `stepAxisPrice_monotone_down` — directional monotonicity above/below target.
- `stepBlock_axes_decoupled` — `provePrice` is independent of `usedDa`, and `daPrice` is independent of `usedProve`.
- `tier_quotes_ordered` — `baseFeeUm ≤ low ≤ medium ≤ high`.
