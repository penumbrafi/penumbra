# Compute Market & ZODA Verification

This chapter specifies Penumbra v2's post-quantum AI compute marketplace,
combining:

1. **Hash-chain (PayWord) compute credits** backed 1:1 by shielded `UM`.
2. **PropAMM liquidity pooling (`RouterPool`)** — turning OpenRouter-style
   multi-provider aggregation into permissionless `UM`-denominated LP yield with
   dynamic utilization pricing and zero impermanent loss.
3. **ZODA $\mathbb{F}_{2^{32}}$ 1-layer SwiGLU MLP auditing (prototype)** —
   local activation-consistency spot-checking over ZODA data availability for
   a single sampled layer (see Known Cryptographic Limitations below).
4. **Simplex-slot-anchored `SpeedCertificate` prototype & SLA routing** —
   experimental throughput attestation bound to Simplex slot hashes (see Known
   Cryptographic Limitations below).

## End-to-End Compute & Audit Flow

```mermaid
flowchart TB
    BUYER["Buyer (Shielded UM)"] --> ROUTER["Router / PropAMM Quote"]
    ROUTER --> PROV["Compute Provider (Inference + PayWord Steps)"]
    PROV --> AUDIT{"ZODA SwiGLU Spot-Check (rel_l2_drift <= max?)"}
    AUDIT -->|"Pass"| SETTLE["Honest Settlement + EWMA TTFT / SpeedTier"]
    AUDIT -->|"Fail"| SLASH["Slash Provider Bond (20% Auditor / 80% LP Pool)"]
```

> **Known Cryptographic Limitations (Prototype / Mainnet-Gated OFF):**
> - **No end-to-end inference binding:** A 1-layer SwiGLU MLP spot-check only
>   verifies local `output ≈ MLP_layer(input)` consistency for
>   provider-committed `(input, output)` pairs. It does **not** bind
>   `input`/`output` to the buyer's prompt, returned text, attention layers, or
>   inter-layer residual stream continuity. A dishonest provider can answer the
>   user with a tiny/quantized model while committing valid `(x, MLP(x))` pairs
>   computed independently.
> - **`SpeedCertificate` is spoofable as prototyped:** Checking
>   `batch.session_id == prompt_seed` plus a 1-layer MLP audit does **not**
>   prove autoregressive token generation. A dishonest provider can evaluate
>   one MLP layer in parallel over dummy vectors stamped with `prompt_seed` to
>   forge a high `tok/s` badge.
> - **Scope of Lean 4 proofs:** The 32 theorems in `ComputePropAmm.lean` verify
>   accounting conservation, governance gating, and replay-check logic — **not**
>   end-to-end ML execution soundness.
> - `enable_compute_router` remains **hard-gated OFF** on mainnet until full
>   end-to-end forward-pass commitment chains / prompt-to-logit verification
>   close these gaps.

> **Implementation & Audit Scope:**
> - **Implemented in `penumbra-2`:** The base compute credit & PayWord channel
>   state machine lives in `crates/pq/pq-pool/src/compute.rs`, the paid
>   OpenAI-compatible proxy lives in `crates/bin/pd/src/compute_provider.rs`,
>   the $\mathbb{F}_{2^{32}}$ ZODA systematic MDS Reed-Solomon DA layer lives in
>   `crates/pq/consensus-simplex/src/zoda.rs`, and the five on-chain
>   `ExternalValueFlow` variants (`ComputeRouterPoolDeposit`,
>   `ComputeRouterPoolWithdraw`, `ComputePropAmmQuoteUpdate`,
>   `ComputeZodaSlash`, `ComputeSpeedAttest`) + machine-checked Lean 4 proofs
>   (`fv/PenumbraV2/ComputePropAmm.lean`) are implemented and verified.
> - **Prototyped in `modgrad-router`:** Full off-chain OpenAI HTTP routing,
>   `MlpTraceBatch` (`MZODA1`) SwiGLU MLP drift auditing, and `SpeedCertificate`
>   verification run end-to-end in `rotkonetworks/modgrad` (`crates/modgrad-router`,
>   commit `b5f4759a`).
> - **No external cryptographic audit** has been performed on the compute
>   market, ZODA-audit, or speed-certificate subsystems.

---

## 1. Base Settlement Layer: Compute Credits & PayWord Channels

### 1.1 Providers, Models, SKUs, and Channels

`crates/pq/pq-pool/src/compute.rs` defines four consensus objects keyed by
domain-separated BLAKE3 sponge digests (via `ligerito::FiatShamir::new_blake3()`
and two `BinaryElem128` challenges):

| Object | Authority / Backing | Key Protocol Constants |
|---|---|---|
| `ComputeProvider` | Bonded `UM` + monotonic authority NFT `computeprovider_<id>_<seq>` (each state transition spends `seq` and mints `seq + 1`) | `MIN_PROVIDER_BOND_UM = 1_000 * 10^6` (`1,000 UM`), `PROVIDER_EXIT_DELAY_BLOCKS = 302_400` (~7 days at 2 s slots) |
| `ModelRecord` | Registry entry keyed by weights-manifest `model_id: Hash32` (`name`, `license`, `format`, `total_bytes`, optional `parent_model_id`) | `MODEL_PUBLISH_FEE_UM = 10 * 10^6` (`10 UM` burned) |
| `ComputeSku` | `(provider_id, model_id, ai_tokens_per_credit, price_um, capacity_per_epoch)`; fungible credit asset `compute_<sku>` backed 1:1 by locked `UM` | `BACKLOG_EPOCHS = 4` (`outstanding <= capacity_per_epoch * 4`) |
| `ComputeChannel` | Locks `credits` behind PayWord `hash_root = H^credits(seed)` + bearer NFT `computechannel_<id>` | `MAX_CHANNEL_CREDITS = 100_000`, `MAX_TX_PAYWORD_STEPS = 25_000`, `MAX_CHANNEL_DURATION = 1_296_000` (~30 days) |

Because `ComputeCreditRefund` burns credits for `credits * price_um` directly
from `s.backing_um` independently of the provider's bond, a provider can exit
once no unexpired open channels remain without taking unrefunded credit holders
hostage. The 7-day exit delay (`PROVIDER_EXIT_DELAY_BLOCKS`) serves as the
natural dispute and ZODA fraud-slash window.

### 1.2 Post-Quantum PayWord Hash Chains

Each step of a channel's hash chain uses the domain tag
`penumbra2-compute-payword-v1`:

$$H(x) = \text{BLAKE3\_Sponge}(\text{"penumbra2-compute-payword-v1"},\, x)$$

The buyer picks a secret `seed`, commits `hash_root = H^{credits}(seed)` when
opening the channel, and pays for cumulative `units` off-chain by revealing:

$$t_{\text{units}} = H^{\text{credits} - \text{units}}(\text{seed})$$

Verification checks $H^{\text{units}}(t_{\text{units}}) \stackrel{?}{=} \text{hash\_root}$
and strict monotonicity (`units > highest_units_paid`). Zero public-key
signatures are required during streaming, making micropayments natively
post-quantum and risking at most one request chunk on either side.

The existing `pd compute-provider` HTTP proxy expects:
- `x-compute-channel`: channel ID hex
- `x-compute-paid-units`: cumulative units covered by the revealed token
- `x-compute-token`: hex-encoded preimage $t_{\text{units}}$

---

## 2. PropAMM Inference Aggregation & DeFi Liquidity Pooling (`RouterPool`)

An OpenAI-compatible inference aggregator (such as OpenRouter) is structurally
identical to a **PropAMM aggregator**: independent providers hold private GPU
inventory and quote dynamic pricing curves, a router selects the best execution
for a buyer's request, and the aggregator charges a spread. Instead of a
centralized 5% take-rate and unverified model quality, `RouterPool` turns the
aggregator into a **permissionless, `UM`-denominated DeFi vault** backed by
cryptographic quality and speed guarantees.

| DeFi Primitive | OpenRouter | Penumbra v2 Compute PropAMM |
|---|---|---|
| PropAMM Makers | Inference vendors / GPU hosts | Bonded `ComputeProvider`s quoting utilization curves |
| Aggregator | Centralized `/v1/chat/completions` API | OpenAI-compatible `RouterPool` router |
| Spread / Take-rate | 5% centralized fee | `spread_bps` (default `150` bps = `1.5%`) earned by `UM` LPs |
| Execution Quality | Trust ("hope weights match") | ZODA $\mathbb{F}_{2^{32}}$ 1-layer SwiGLU MLP audit + slashing |
| Latency / Speed | Self-reported / opaque | Simplex-slot VRF `SpeedCertificate` + SLA discounts |

### 2.1 Dynamic PropAMM Quote Curves

Each provider registers a utilization curve instead of re-minting fixed-price
SKUs on load spikes:

- `base_price_um`: base price in micro-`UM` per credit unit (e.g., 1,000 tokens).
- `slope_bps`: linear surge multiplier added at 100% utilization (e.g., `10_000`
  doubles price at full load).
- `capacity_tps`: nominal concurrent load slots.
- `active_inflight`: current active/recent load slots.

Utilization and effective price are computed purely in integer arithmetic:

$$u = \min\!\left(10{,}000,\; \left\lfloor \frac{10{,}000 \cdot \text{active\_inflight}}{\text{capacity\_tps}} \right\rfloor\right)$$

$$p_{\text{eff}} = \left\lfloor \frac{\text{base\_price\_um} \cdot \left(10{,}000 + \left\lfloor \frac{\text{slope\_bps} \cdot u}{10{,}000} \right\rfloor\right)}{10{,}000} \right\rfloor$$

When a cheaper provider saturates, its effective price rises automatically and
the router smoothly shifts marginal traffic to the next provider.

### 2.2 ERC-4626 LP Vault, Pooled PayWord Channels & Conservation

1. **Single-asset `UM` LP shares (zero impermanent loss):** LPs deposit `UM`
   and receive shares minted with ERC-4626 floor rounding:
   $$\text{shares} = \begin{cases} \text{amount\_um} & \text{if } S = 0 \text{ or } E = 0 \\ \left\lfloor \frac{\text{amount\_um} \cdot S}{E} \right\rfloor & \text{otherwise} \end{cases}$$
   where $S = \text{total\_lp\_shares}$ and $E = \text{lp\_equity\_um}$.
   Withdrawals burn shares and return $\lfloor \text{shares} \cdot E / S \rfloor$.
2. **Pooled PayWord channels:** Rather than every buyer opening dozens of
   per-provider channels, `RouterPool` maintains pre-funded `PayWordChannel`s
   with active providers. Buyers fund one balance and hit a single endpoint.
3. **Revenue & slash accrual:** Every routed request charges the buyer
   $\text{provider\_cost} + \text{spread}$ (where
   $\text{spread} = \lfloor \text{provider\_cost} \cdot \text{spread\_bps} / 10{,}000 \rfloor$),
   credits $\text{provider\_cost}$ to `provider_owed_um`, and credits
   $\text{spread}$ directly into `lp_equity_um`. On a proven ZODA fraud slash,
   `auditor_bounty_bps` (default `2_000` = `20%`) pays the auditor and the
   remaining `80%` accrues directly to `lp_equity_um`.
4. **Optional Bond Delegation Pools (roadmap):** Home GPU operators lacking
   `1,000 UM` can rent slashable bond backing from LPs in exchange for a
   revenue share.

### 2.3 Exact Conservation Invariant

Every state transition (`deposit_lp`, `withdraw_lp`, `deposit_buyer`,
`route_and_settle_with_sla`, `apply_zoda_slash`) preserves exact conservation:

$$\text{pool\_cash\_um} = \text{lp\_equity\_um} + \sum_{b} B_b + \sum_{p} O_p + \sum_{a} A_a$$

where $B_b$ are buyer balances, $O_p$ are provider PayWord settlement balances,
and $A_a$ are unclaimed auditor bounties. When a slash pulls `slashed_um` from a
provider's external escrowed bond, both `pool_cash_um` and
`auditor_bounty + pool_recovery` increase by exactly `slashed_um`.

### 2.4 Eligibility & Routing Rule

Given `(model_name, min_quality_tier, min_speed_tier)`, the router selects the
non-slashed provider with:
1. `provider.model_name == model_name`
2. `provider.quality_tier.rank() >= min_quality_tier.rank()` (`bf16 (3) >= fp8 (2) >= q4 (1)` — higher precision may fulfill lower-tier requests if cheaper, never the reverse)
3. `provider.verified_speed_tier.rank() >= min_speed_tier.rank()` (when specified)
4. Minimum `effective_price_um`, tie-breaking on lower `ewma_ttft_ms`.

---

## 3. ZODA $\mathbb{F}_{2^{32}}$ 1-Layer SwiGLU MLP Quality Verification

### 3.1 Why Full zkML Is Not Used — and Why 1-Layer MLP Auditing Works

Full zero-knowledge proving of a 7B–70B LLM forward pass per request remains
orders of magnitude too expensive for live serving, especially over binary
extension fields. Conversely, checking only a model's file hash on disk proves
nothing about runtime execution, and re-running all 48–80 layers requires
checker nodes with datacenter GPUs.

The key architectural insight is that in modern transformer LLMs (Qwen, Llama,
DeepSeek dense blocks), **roughly two-thirds of weights and FLOPs reside in the
token-independent SwiGLU MLP block**:

$$x_{\text{norm}} = \text{RMSNorm}(x), \qquad h = \text{SiLU}(W_{\text{gate}}\, x_{\text{norm}}) \odot (W_{\text{up}}\, x_{\text{norm}}), \qquad y = W_{\text{down}}\, h$$

Because the MLP takes **zero KV cache**, auditing a single sampled
`(layer_idx, token_pos)` entry $(x, y)$ requires loading only that one layer's
weights (~0.5–1.5 GiB in BF16 even for a 70B model). Any consumer 8 GiB GPU can
therefore audit providers serving massive models.

### 3.2 Trace Commitment over Penumbra's ZODA DA

ZODA itself proves *data availability and non-equivocation* (preventing a
provider from withholding disputed activations or retroactively patching
layers), not arithmetic correctness. Combining ZODA with 1-layer spot-checking
yields a **local activation-consistency check** (not a complete end-to-end
inference fraud proof — see the prompt/output/inter-layer binding caveat at the
top of this chapter):

1. **Binary serialization (`MlpTraceBatch`, magic `MZODA1\0\0`):**
   - `model_id: [u8; 32]`
   - `session_id: [u8; 32]` (bound to the request or Simplex VRF `prompt_seed`)
   - `entry_count: u32` (little-endian)
   - For each entry: `(layer_idx: u32, token_pos: u32, in_len: u32, out_len: u32, input_bf16: [u16; in_len], output_bf16: [u16; out_len])` using IEEE-754 BF16 round-to-nearest-even encoding.
2. **ZODA $\mathbb{F}_{2^{32}}$ encoding:** Exact reuse of
   `crates/pq/consensus-simplex/src/zoda.rs` — systematic MDS Reed-Solomon over
   `BinaryElem32` evaluation points `0..n` (default `k = 3, n = 7` or
   `k = 4, n = 11`), committed to a 32-byte `zoda_root` using BLAKE3 sponge
   Merkle domains:
   - `penumbra2-zoda-shard` (leaf: `(index, original_len, k, n, words)`)
   - `penumbra2-zoda-node` (internal node: `left || right`)
   - `penumbra2-zoda-empty` (power-of-two padding)
3. **Reconstruction & tamper rejection:** Any auditor downloads `k` distinct
   shards, checks each Merkle inclusion proof against `zoda_root`, performs
   Lagrange interpolation over $\mathbb{F}_{2^{32}}$, and re-encodes to verify
   the reconstructed payload reproduces `zoda_root` identically.

### 3.3 Deterministic Challenge & Precision-Tier Drift Bounds

To prevent selective honesty, the challenged entry index is derived via
Fiat-Shamir:

$$\text{idx} = \text{u64\_le}\!\left(\text{BLAKE3\_Sponge}(\text{"penumbra2-zoda-audit-challenge"},\, \text{zoda\_root} \parallel \text{sample\_seed})[0..8]\right) \bmod |\text{entries}|$$

The auditor executes **only** `layers[entry.layer_idx]` in reference BF16 on
`entry.input_bf16` to obtain $y_{\text{ref}}$, then computes:

$$\text{rel\_l2\_drift} = \frac{\|y_{\text{claimed}} - y_{\text{ref}}\|_2}{\|y_{\text{ref}}\|_2}$$

Rather than banning quantization outright, Penumbra v2 registers **honest
precision tiers**, each priced freely by the market and enforced by its own
relative $L_2$ drift ceiling:

| Tier | Rank | Max Allowed `rel_l2_drift` (`ε`) | Intended Backend |
|---|---:|---:|---|
| `bf16` | `3` | `0.015` | Reference BF16 weights/activations (absorbs benign cross-GPU rounding) |
| `fp8` | `2` | `0.090` | E4M3FN FP8 quantized serving |
| `q4` | `1` | `0.250` | Group-32 symmetric INT4 / Q4_0 serving |

If $\text{rel\_l2\_drift} > \varepsilon$, the provider is marked `slashed = true`
(removed from routing immediately), `bond_um * slash_bps / 10_000` is pulled
from its bond, `20%` pays the auditor bounty, and `80%` recovers to `RouterPool`
LP equity.

### 3.4 Measured Prototype Separation (`modgrad-router zoda-demo`)

Measured in release mode on 8 SwiGLU layers (`hidden=256`, `intermediate=768`,
`k=3`, `n=7`, `16,716 B` trace):

| Scenario | Declared Tier | Encode (ms) | Audit (ms) | `rel_l2_drift` | `max_abs_err` | Limit | Verdict |
|---|---|---:|---:|---:|---:|---:|---|
| Honest BF16 | `bf16` | `0.22` | `0.73` | `0.00000` | `0.00000` | `0.015` | `PASS` |
| Honest FP8 | `fp8` | `0.19` | `0.69` | `0.05857` | `0.05713` | `0.090` | `PASS` |
| FP8 as BF16 (cheat) | `bf16` | `0.18` | `0.68` | `0.06339` | `0.05493` | `0.015` | `SLASH!` |
| Q4 as BF16 (cheat) | `bf16` | `0.17` | `0.89` | `0.19800` | `0.21301` | `0.015` | `SLASH!` |
| Honest Q4 | `q4` | `0.17` | `0.68` | `0.21949` | `0.21924` | `0.250` | `PASS` |

*(Note: Real cross-GPU BF16 variance between AMD RDNA3/RDNA4 and NVIDIA
Hopper/Ada remains to be measured on full checkpoints before locking mainnet
`ε` values.)*

---

## 4. Simplex-Slot-Anchored `SpeedCertificate` (Prototype) & SLA Routing

No pure zero-knowledge proof can prove wall-clock execution speed on its own: a
slow CPU running for hours produces an identical algebraic proof to a GPU
running in milliseconds. Proving throughput therefore requires an unpredictable
challenge, an external consensus clock, **and** a binding to genuine sequential
autoregressive work. Penumbra v2's **2.0-second Simplex BFT slots**
(`SIMPLEX_SLOT_MS = 2_000`) supply the challenge and clock, while end-to-end
autoregressive binding remains an **open requirement** before mainnet
activation.

### 4.1 Prototype Throughput Calculation (`SpeedCertificate`)

1. **Challenge derivation (block `start_slot`):**
   $$\text{prompt\_seed} = \text{BLAKE3\_Sponge}(\text{"penumbra2-speed-vrf-v1"},\, \text{start\_slot}_{\text{le}} \parallel \text{block\_hash} \parallel \text{model\_id} \parallel \text{target\_tokens}_{\text{le}})$$
   Because `block_hash` is unpredictable prior to `start_slot`, precomputation
   is impossible.
2. **Burst inference & ZODA commit (`end_slot`):** The provider generates
   $T = \text{tokens\_generated}$ tokens and submits a `SpeedCertificate`
   containing `(provider_id, model_id, declared_tier, start_slot, start_block_hash, end_slot, tokens_generated, prompt_seed, zoda_root, slot_ms)`
   included on-chain by `end_slot > start_slot`.
3. **Verification rules (`verify_speed_certificate`):**
   - Enforce `end_slot > start_slot`, `tokens_generated > 0`, `slot_ms > 0`.
   - Re-derive `prompt_seed` from `(start_slot, start_block_hash, model_id, tokens_generated)` and reject mismatches.
   - Run the ZODA 1-layer SwiGLU MLP audit on `zoda_root` against `declared_tier`.
   - **Replay defense:** Enforce `zoda_audit.batch_session_id == cert.prompt_seed`, rejecting any recycled trace from an earlier burst.
   - Compute the **nominal** slot-window rate (subject to the autoregressive
     binding limitation above):
     $$\text{proven\_tok\_per\_s} = \frac{T}{(\text{end\_slot} - \text{start\_slot}) \cdot (\text{slot\_ms} / 1000)}$$
     *(Note: in the current prototype, this reflects 512 committed batch entries
     landing within 3 slots / 6.0 s = `85.3/s`, not yet verified sequential
     autoregressive decoding from `prompt_seed`.)*
4. **Badge or slash:** Passing attestations award the provider an objective
   `SpeedTier` badge; failing the ZODA check slashes `provider.bond_um` (defeating
   tiny-model or Q4 speed spoofing).

| `SpeedTier` | Rank | Minimum Proven Throughput (`tok/s`) |
|---|---:|---:|
| `economy` | `1` | `>= 20.0` |
| `fast` | `2` | `>= 60.0` |
| `turbo` | `3` | `>= 150.0` |

### 4.2 Per-Request SLA Discounts & Live Failover

Between periodic Simplex-slot burst proofs, each live request enforces the
provider's declared SLA (`sla_target_ttft_ms`, `sla_target_tps`,
`sla_penalty_bps`):

- If `observed_ttft_ms > sla_target_ttft_ms` or
  `observed_tok_per_s < sla_target_tps`, `provider_cost` is automatically
  discounted by `sla_penalty_bps` (`floor(gross_cost * sla_penalty_bps / 10_000)`),
  and the buyer pays only the discounted cost plus LP spread.
- Each completed request updates `ewma_ttft_ms = 0.8 * prev + 0.2 * observed`
  for future PropAMM tie-breaking.
- Over streamed SSE responses, releasing one PayWord step per `M` tokens allows
  the router to abort and fail over mid-stream while risking at most one chunk.

### 4.3 Measured Prototype Speed Demo (`modgrad-router speed-demo`)

| Scenario | Tokens | Slots (2 s) | Proven `tok/s` | `rel_l2_drift` | Verdict |
|---|---:|---:|---:|---:|---|
| Honest BF16 Fast | `512` | `3` | `85.3` | `0.00000` | `VERIFIED fast` |
| Honest BF16 Economy | `160` | `4` | `20.0` | `0.00000` | `VERIFIED economy` |
| Q4-as-BF16 Cheat | `512` | `1` | `256.0` | `0.21760` | `ZODA SLASH!` |
| Precomputed Replay | `512` | `1` | `256.0` | — | `REJECTED` (`session_id` mismatch) |

---

## 5. Threat Model & Mitigations

| Attack | Current Status / Mitigation |
|---|---|
| Silent quantization on **honestly bound** traces | ZODA 1-layer SwiGLU MLP spot-check flags `rel_l2_drift > ε`; slashes `bond_um` (20% bounty / 80% LP recovery) |
| **Fake / decoupled MLP trace** (run tiny model for user, commit unrelated valid MLP pairs) | **OPEN GAP (gated OFF on mainnet):** requires prompt/output & inter-layer residual-stream binding |
| **Parallel dummy `SpeedCertificate`** (evaluate 1 MLP layer on dummy vectors with `session_id = prompt_seed`) | **OPEN GAP (gated OFF on mainnet):** requires autoregressive commitment chaining from `prompt_seed` |
| Withholding disputed layer activations | ZODA $\mathbb{F}_{2^{32}}$ RS encoding (`k`-of-`n`) guarantees availability once `zoda_root` is accepted |
| Precomputed trace replay (identical `prompt_seed`) | Verifier enforces `batch.session_id == prompt_seed` (does not by itself prevent fresh dummy traces) |
| ERC-4626 LP share-inflation attack | Floor-rounding share minting and exact balance conservation invariant (`pool_cash_um == lp_equity_um + buyers + providers_owed + auditors`) |
| Provider exit hostage | `ComputeCreditRefund` draws solely from `s.backing_um`, independent of `provider.bond_um`; exit delay enforces the 7-day slash window |
| Partial-layer cheating (cheat only fraction $p$ of layers) | Each random audit catches a cheated layer with probability $p$; over $m$ independent audits, detection probability is $1 - (1 - p)^m$ |

---

## 6. On-Chain Implementation & Formal Verification

### 6.1 Implemented `ExternalValueFlow` Variants (`crates/pq/pq-pool`)

All five variants are **gated behind `policy.allow_experimental_defi_flows`**
(fail-closed in `TxApplyPolicy::mainnet()`):

1. `ComputeRouterPoolDeposit` / `ComputeRouterPoolWithdraw` — shielded `UM`
   deposits and withdrawals against ERC-4626 `compute_router_lp_share` tokens
   using virtual offset $V = 1{,}000{,}000$ (`u64::try_from`, zero silent
   truncation) and same-tx deposit+withdraw / deposit+slash sandwich rejection.
2. `ComputePropAmmQuoteUpdate` — provider-NFT-authorized dynamic utilization
   curve (`base_price_um`, `slope_bps`, `capacity_tps`, `precision_tier`, SLA
   targets and penalty).
3. `ComputeZodaSlash` — fail-closed behind ephemeral consensus authorization
   `authorized_zoda_slashes[(provider_id, zoda_root)] = (declared_tier, measured_drift_ppm, slash_bps)`
   (consumed atomically on apply, pinning exact `slash_bps` so offenders cannot
   self-slash for `1` bps); slashes a provider's bond when
   `measured_drift_ppm > max_allowed_ppm`, minting `20%` (`AUDITOR_BOUNTY_BPS`)
   to the auditor's shielded note and crediting `80%` to `RouterPool` LP equity
   when `total_lp_shares > 0` — or permanently burning it into
   `total_burned_slash_um` when `total_lp_shares == 0` so zero-LP withdrawals
   cannot grant slash immunity or let the next depositor steal orphaned recovery
   (with duplicate-root replay protection via `slashed_zoda_roots`). Independent
   subsequent frauds continue slashing remaining `bond_um` down to `0`, and
   consensus-authorized slashes remain executable even during an emergency
   pause (`enable_compute_router = false`). `ComputeProviderExit` and
   `ComputeProviderClaimBond` both reject zero-bond providers; claiming sets
   `bond_um = 0`.
4. `ComputeSpeedAttest` — fail-closed behind `end_slot <= height`,
   `end_slot - start_slot <= MAX_SPEED_WINDOW_SLOTS (1,024)`,
   `start_slot >= last_speed_slot`, `!slashed_zoda_roots.contains(zoda_root)`,
   finalized `authorized_slot_hashes[start_slot]` (pruned to O(1)
   `MAX_SPEED_SLOT_HISTORY = 4,096`), Simplex-slot-anchored VRF
   `prompt_seed`, `batch_session_id == prompt_seed`, and consensus-verified
   `authorized_speed_zoda_roots` (consumed atomically, `u128` slot-duration
   arithmetic with no `u64` saturation artifact). `used_hash_roots` is persisted
   to block closed-channel hash-root reuse across restarts,
   `ComputeMarket::commitment()` is folded into both
   `PqShieldedPool::state_commitment()` and `state_root()` with explicit
   domain-separated option tags, and `set_block_height` keeps
   `gov_registry.current_height` and `compute.height` synchronized.
5. **Proxy, ZODA & admin hardening:** `pd compute-provider` reserves
   prepaid `in_flight_units` atomically with drop-safe release (blocking
   concurrent free-inference races), verifies PayWord advances incrementally
   (`delta <= 1,000` steps) in constant time outside the mutex, caps JSON
   request bodies (`256 KiB`), and persists channel state atomically with `0600`
   permissions and `sync_all()`. `zoda.rs` enforces `n <= MAX_ZODA_SHARDS
   (1,024)` and `payload <= MAX_ZODA_PAYLOAD_BYTES (64 MiB)` prior to allocation
   and zeroizes secret/blinding polynomials before returning. `rpc_security.rs`
   compares fixed-width BLAKE3 token digests in constant time, requires `>= 8`
   bytes on non-loopback binds, and rejects extended reverse-proxy headers
   (`via`, `x-forwarded-host`, `x-forwarded-proto`, `true-client-ip`).
6. **Follow-up — `ligerito-vm` proof aggregation:** Fold batches of epoch ZODA
   audits and `SpeedCertificate` checks into a single `~149 KB` Ligerito proof
   verified in `~1 ms` on consensus validators (keeping raw customer prompts
   private under `ZkMode::Hvzk`).

### 6.2 Machine-Checked Lean 4 Theorems (`fv/PenumbraV2/ComputePropAmm.lean`)

**32 theorems**, zero `sorry`s, standard axioms only (checked by
`fv/PenumbraV2/AxiomCheck.lean`):

1. `router_pool_deposit_withdraw_conservation` — LP deposits and withdrawals
   preserve `poolCash = lpEquity + buyers + providersOwed + auditors`.
2. `router_pool_route_sla_conservation` — SLA-discounted routing with LP spread
   preserves exact pool conservation.
3. `zoda_slash_exact_split_and_bond_bound` — ZODA slash never exceeds `bondUm`,
   splits `slashed = bounty + recovery` identically, and preserves `PoolInv`.
4. `propamm_quote_monotonic_in_utilization` — effective dynamic price is
   monotonically non-decreasing in utilization.
5. `speed_cert_replay_impossibility` — traces with
   `batchSessionId ≠ promptSeed` are unconditionally rejected.
6. `speed_tier_sound_threshold` — every non-zero speed badge guarantees its
   exact throughput floor (`turbo ≥ 150`, `fast ≥ 60`, `economy ≥ 20` tok/s).
7. `erc4626_virtual_offset_solvency_invariant` — virtual offset `V = 1_000_000`
   inductively preserves `S ≤ E` across deposit, slash recovery, and withdraw,
   and guarantees `umOut ≤ E` for every withdrawal.
8. `erc4626_roundtrip_no_profit` — depositing `a` and immediately burning the
   minted shares returns `≤ a` (zero risk-free rounding drain).
9. `zoda_slash_requires_consensus_auth` — `ComputeZodaSlash` without matching
   consensus authorization returns `none`.
10. `speed_attest_requires_auth_and_height_bound` — `ComputeSpeedAttest`
    enforces `endSlot ≤ height`, slot monotonicity, finalized block hash, and
    audited ZODA trace authorization.
11. `same_tx_deposit_slash_or_withdraw_rejected` — same-tx deposit+withdraw or
    deposit+slash sandwiching is unconditionally rejected.
12. `gov_feature_gate_fail_closed` — mainnet strictly rejects disabled module
    flags.
13. `gov_module_isolation` — enabling one governance module never enables
    another.
14. `gov_emergency_pause_preserves_lp_exit` — pausing `enable_compute_router`
    blocks new deposits while preserving withdrawals for existing LPs.
15. `gov_param_update_preserves_bounds` — validated governance config updates
    preserve all parameter bounds and strict `bf16 < fp8 < q4` tier ordering.
16. `buggy_self_slash_1bps_saves_9999_bond` (regression counterexample) —
    caller-chosen `slash_bps = 1` lets an offender reclaim 99.99% of bond.
17. `fixed_zoda_slash_binds_exact_bps` — rejects any `slash_bps` diverging from
    consensus authorization.
18. `buggy_zero_lp_blocks_slash_dos` (regression counterexample) — rejecting
    slashes at `total_lp_shares = 0` grants slash immunity.
19. `fixed_zero_lp_slash_burns_recovery_and_preserves_solvency` — burns recovery
    at `shares = 0`, preserving exact 1:1 deposit/withdraw for the next LP.
20. `slashed_provider_cannot_settle_and_zero_bond_cannot_exit` — blocks
    settlement and zero-bond exit tickets while keeping buyer refunds live.
21. `buggy_single_slash_immunizes_second_fraud` (regression counterexample) —
    blocking slashes on `p.slashed = true` immunizes repeat offenders.
22. `fixed_multi_slash_drains_remaining_bond` — drains remaining bond across
    independent `zoda_root` frauds while rejecting duplicates.
23. `buggy_pause_blocks_zoda_slash_during_exit` (regression counterexample) —
    pausing consensus-authorized slashes lets cheaters wait out exit delay.
24. `fixed_pause_preserves_lp_exit_and_authorized_slash` — keeps both LP exits
    and consensus-authorized slashes live during emergency pause.
25. `fixed_slot_history_bounded_by_cap` — keeps `authorized_slot_hashes` size
    bounded by `MAX_SPEED_SLOT_HISTORY`.
26. `buggy_proxy_concurrent_race_doubles_free_inference` (regression
    counterexample) — missing `inFlight` reservation allows concurrent
    double-spend of 1 prepaid unit.
27. `fixed_proxy_inflight_reservation_blocks_concurrent_drain` — reserves
    prepaid units atomically bounded by `paid` and `credits`.
28. `buggy_zoda_unbounded_k_triggers_oom` (regression counterexample) —
    unbounded `k = n` admits OOM/CPU bombs.
29. `fixed_zoda_bounds_shards_and_payload` — enforces `1 <= k <= n <= 1024`,
    `payload <= 64 MiB`, and `k <= shardsLen`.
30. `buggy_proxy_unbounded_payword_step_dos` (regression counterexample) —
    unbounded root hashing allows 100,000-step CPU DoS per HTTP request.
31. `fixed_proxy_incremental_payword_bounds_work` — bounds incremental PayWord
    verification strictly to `1 <= delta <= 1000`.
32. `fixed_admin_digest_eq_no_length_branch` — fixed-width digest comparison
    eliminates token-length branching.

---

## 7. Governance Empowerment, Per-Module Feature Flags & Emergency Pause

To keep the Penumbra v2 mainnet launch surface minimal while empowering on-chain
governance to stage rollouts and tune live risk parameters without chain halts,
`GovProposalRegistry` carries a validated `PqGovernanceConfig` (all module flags
default to `false` on mainnet; persisted in Cnidarium JMT via `#[serde(default)]`):

| Module Flag (default `false`) | Flows Gated |
|---|---|
| `enable_staking_governance` | `StakeUndelegateClaim`, `GovernanceDelegatorVote`, `LqtVote`, `CompanyProposalVote` |
| `enable_dex_auctions` | `DexPositionOpen`, `DexPositionClose`, `DutchAuctionSchedule`, `DutchAuctionWithdraw` |
| `enable_escrow` | `EscrowOpen`, `EscrowRelease`, `EscrowZkSettle` |
| `enable_lending_margin` | `LoanOfferOpen`, `LoanOfferCancel`, `MarginPositionOpen`, `MarginPositionClose` |
| `enable_syndicates` | `SyndicateSubscribe`, `SyndicateRedeem` |
| `enable_compute_router` | `ComputeRouterPoolDeposit`, `ComputePropAmmQuoteUpdate`, `ComputeZodaSlash`, `ComputeSpeedAttest` *(withdrawals remain un-hostaged whenever `total_lp_shares > 0`)* |

Bounded governance-tunable compute parameters (enforced by
`PqGovernanceConfig::validate()`):

| Parameter | Default | Valid Range |
|---|---:|---|
| `compute_auditor_bounty_bps` | `2_000` (20%) | `0..=5_000` (max 50%) |
| `compute_min_provider_bond_um` | `1_000_000_000` (1,000 UM) | `>= 100_000_000` (100 UM) |
| `compute_bf16_max_drift_ppm` | `15_000` (0.015) | `1_000..=50_000` |
| `compute_fp8_max_drift_ppm` | `90_000` (0.090) | `10_000..=150_000` |
| `compute_q4_max_drift_ppm` | `250_000` (0.250) | `50_000..=400_000` |

Strict tier ordering (`bf16 < fp8 < q4`) is enforced on every update. If
governance toggles `enable_compute_router` back to `false` (emergency pause),
new deposits and router state mutations halt immediately while existing LPs can
always execute `ComputeRouterPoolWithdraw` to exit cleanly.
