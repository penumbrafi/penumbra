# Decentralized Compute OpenRouter

This chapter specifies Penumbra v2's OpenAI-compatible decentralized inference
gateway (`pcli pq compute gateway`) and paid provider proxy
(`pd compute-provider`). Together they let any OpenAI SDK client route chat
completions across permissionless, bonded `ComputeProvider`s using
post-quantum PayWord micropayments, private local reputation, and strict
client- and provider-side bounds.

> **Status & Scope Callout:**
> - **Mainnet feature gate:** Per `docs/protocol/src/v2/compute.md`,
>   `enable_compute_router` remains **hard-gated OFF on mainnet** until
>   end-to-end prompt-to-logit forward-pass commitment chains close the known
>   1-layer ZODA MLP / `SpeedCertificate` prototype limitations.
> - **Implemented today:** `pcli pq compute gateway`
>   (`crates/bin/pcli/src/command/pq/compute/gateway.rs`),
>   `pd compute-provider` (`crates/bin/pd/src/compute_provider.rs`), the base
>   PayWord credit/channel state machine (`crates/pq/pq-pool/src/compute.rs`),
>   and the 4 machine-checked Lean 4 theorems in
>   `fv/PenumbraV2/ComputeOpenRouter.lean` (bounded BPE billing, bounded
>   failover termination, and RAII `InFlightGuard` concurrency conservation).
> - **Protocol-spec extensions:** The `:cheapest` / `:fastest` model selector
>   suffixes, explicit `models: [...]` fallback arrays, EWMA latency/throughput
>   scoring, and streamed SSE metering described below are protocol-level
>   extensions not yet parsed by the current MVP `gateway.rs` /
>   `compute_provider.rs` (which currently rank by local strikes/failures then
>   price per token, retry up to 2 channels on `402 Payment Required`, and force
>   `stream: false`). Each section calls out where the MVP ends and the
>   extension begins.

---

## 1. Architecture

```mermaid
flowchart LR
    Client["OpenAI Client\n(/v1/chat/completions)"]
    GW["pcli pq compute gateway\n(Local 127.0.0.1:8787)\n• Local private reputation\n• BPE overbilling cap\n• Channel & wallet book"]
    Chain["Penumbra v2 Chain\nComputeMarket / RouterPool\nPayWord Channels"]
    Prov["pd compute-provider\n(127.0.0.1:26910)\n• 3-phase lock discipline\n• InFlightGuard RAII\n• POST /v1/compute/pay"]
    LLM["Local Model Server\nvLLM / llama.cpp / Ollama"]

    Client -->|"OpenAI HTTP / SSE"| GW
    GW <-->|"Query /compute/models\nMint credits & open channel"| Chain
    GW -->|"POST /v1/chat/completions\nx-compute-channel\nx-compute-paid-units\nx-compute-token"| Prov
    Prov -->|"Query /compute/market\n& /status"| Chain
    Prov -->|"Capped JSON / SSE\n(n, best_of stripped)"| LLM
    LLM -->|"Completion / SSE stream"| Prov
    Prov -->|"Response + headers:\nx-compute-request-units\nx-compute-consumed-units"| GW
    GW -->|"OpenAI JSON / SSE"| Client
```

Unlike centralized aggregators, the buyer's wallet runs the router locally:
reputation history, aliases, and PayWord seeds remain on the buyer's machine,
while providers never need accounts, API keys, or custody of user funds beyond
the units verified in the current PayWord chain.

---

## 2. Model Routing & Failover

### 2.1 Content-Addressed Model Resolution Only

Every request names a model by either:

1. A **64-character lowercase hex BLAKE3 model ID** (from the on-chain
   `ModelRecord` registry), or
2. A **local `--alias NAME=MODEL_ID`** configured on `pcli pq compute gateway`.

Raw hub names (such as `llama-3.1-8b`) are **not unique** and **never route**.
The gateway resolves the model ID against `GET /compute/models` to obtain the
candidate list of active provider SKUs with announced endpoints.

### 2.2 Selector Suffixes & Explicit Fallbacks

To match OpenRouter ergonomics without centralizing routing state, the
protocol defines three buyer-side selectors *(protocol-spec extensions; not yet
parsed in `gateway.rs`)*:

- **`:cheapest`** — rank eligible, non-struck candidates by effective price per
  AI token (`price_um / ai_tokens_per_credit`, compared via exact `u128`
  cross-multiplication to avoid rounding drift). This matches the default price
  tie-breaker implemented in `gateway.rs`.
- **`:fastest`** — rank eligible, non-struck candidates by private local EWMA
  latency/throughput metrics (preferring lower TTFT and higher observed
  `tok/s`), breaking ties by price per AI token.
- **Explicit fallback list (`models: [...]`)** — accepts an ordered array of
  model IDs or local aliases. If all providers for the primary model fail or
  exhaust capacity, the router advances to the next model in the list.

### 2.3 Bounded Failover Recursion

Failover iterates over the ranked candidate list with a hard attempt budget
`max_attempts`:

- Each candidate provider is visited at most once.
- Recursion stops immediately on the first successful response, candidate
  exhaustion, or `max_attempts == 0`.
- Total providers contacted is strictly bounded by
  $\min(\text{max\_attempts},\, |\text{candidates}|)$ (formally proved in
  `failover_terminates_within_budget`).

In the current MVP `gateway.rs`, `for _attempt in 0..2` performs up to 2
channel attempts per request, retiring channels that return
`402 Payment Required` (recording a strike if the refusal demands units beyond
what the gateway verified, or a failure otherwise).

---

## 3. Private Local EWMA Reputation

Reputation is stored solely on the buyer's machine in
`pq-gateway-reputation.json` (adjacent to `pq-wallet.json`) and **never leaves
the local host**. This prevents provider-side sybil profiling, cross-user
tracking, or censorship of routing preferences.

Each provider entry (`ProviderRecord`) tracks:

| Field | Status | Purpose |
|---|---|---|
| `ok` | Implemented | Count of requests within the derived BPE usage bound |
| `strikes` | Implemented | Count of overbilling claims or demands for unverified units |
| `failures` | Implemented | Count of refused, unreachable, or non-2xx requests |
| `ewma_ttft_ms` / `ewma_tok_per_s` | Spec extension | Exponentially weighted latency and throughput for `:fastest` scoring (cf. `ewma_ttft_ms = 0.8 * prev + 0.2 * observed` in `docs/protocol/src/v2/compute.md`) |

### 3.1 Ranking & Struck-Provider Demotion

Candidate SKUs are ordered by:

1. `strikes > 0` (**struck providers are always sorted last**),
2. Net failure margin (`failures.saturating_sub(ok)`),
3. Price per AI token (`price_um * other.tokens_per_credit` vs.
   `other.price_um * tokens_per_credit`).

When reusing open channels, the gateway **skips any channel belonging to a
struck provider whenever at least one clean provider exists**.

### 3.2 Probation Caps for Unknown Providers

Providers without sufficient positive history (`ok < PROBATION_REQUESTS` or
`strikes > 0`) are limited to small, short-lived channels to cap worst-case
griefing or abandonment exposure:

| Constant | Value | Role |
|---|---:|---|
| `PROBATION_CREDITS` | `10` | Maximum credits locked per channel for an untrusted provider |
| `PROBATION_BLOCKS` | `3_600` | Maximum channel lifetime in blocks during probation |
| `PROBATION_REQUESTS` | `5` | Good requests (`strikes == 0`) required before raising limits to `--channel-credits` / `--channel-blocks` |

---

## 4. SSE Streaming & BPE Overbilling Cap

### 4.1 Byte-Level BPE Usage Bound

Because upstream inference tokenizers run on untrusted provider hardware, the
gateway never trusts a provider's reported `x-compute-request-units` blindly.
Under byte-level BPE (UTF-8), each token encodes at least 1 byte, yielding a
conservative upper bound on billable tokens:

- **Request cap:** If the client omits `max_tokens`, the gateway sets
  `DEFAULT_MAX_TOKENS = 1_024` (and clamps explicit values to
  `1..=DEFAULT_MAX_TOKENS * 32`).
- **Prompt bound:**
  $$\text{prompt\_bound} = \text{prompt\_bytes} + \text{PROMPT\_SLACK\_TOKENS} + \text{PER\_MESSAGE\_SLACK\_TOKENS} \times |\text{messages}|$$
  with `PROMPT_SLACK_TOKENS = 256` and `PER_MESSAGE_SLACK_TOKENS = 16`.
- **Total bound:**
  $$\text{bound\_tokens} = \text{prompt\_bound} + \min(\text{completion\_bytes} + 8,\; \text{max\_tokens})$$
  $$\text{bound\_units} = \left\lceil \frac{\text{bound\_tokens}}{\text{ai\_tokens\_per\_credit}} \right\rceil$$

The gateway settles strictly:

$$\text{billableUnits}(\text{claimed}, \text{bound}) = \min(\text{claimed}, \text{bound}) \le \text{bound}$$

This cap holds unconditionally (proved in `bpe_token_bound_caps_overbilling`).
If `claimed > bound_units`, the gateway records a **strike** against the
provider, pays only `bound_units`, and avoids reusing that provider's channel
when clean alternatives exist.

### 4.2 Streaming SSE Metering & Final Payment

- **Pay-as-you-stream (spec extension):** Over Server-Sent Events (SSE), the
  gateway meters incremental completion bytes as chunks arrive, verifying each
  running usage claim against the live BPE bound. Revealing one PayWord step
  per chunk bounds both sides' exposure to at most a single chunk; on an
  overbilling claim or stall, the gateway aborts the stream, records a strike
  or failure, and fails over to the next candidate.
  *(Note: the current MVP proxy forces `stream: false` and settles per
  completed HTTP response.)*
- **Final payment (`POST /v1/compute/pay`):** Normally the payment token for
  request $k$ rides in the `x-compute-channel` / `x-compute-paid-units` /
  `x-compute-token` headers of request $k + 1$. When a channel reaches
  `consumed == credits`, no future request will carry the last payment, so the
  gateway marks the channel `done = true` and delivers the final preimage via
  `POST /v1/compute/pay` on the provider proxy.

---

## 5. Provider-Side Concurrency & RAII `InFlightGuard` Drop Safety

`pd compute-provider` sits in front of an OpenAI-compatible backend (vLLM,
llama.cpp, Ollama) and enforces strict prepayment, CPU DoS, and concurrency
invariants without holding its global mutex across network I/O or hashing.

### 5.1 Three-Phase Lock Discipline

1. **Phase 1 — Snapshot (brief lock, released before I/O):** Lock `Inner`, clone
   cached `ChannelState` if present, and release immediately. If uncached, fetch
   the channel from `GET /compute/market`, verify it is unsettled and belongs
   to this `provider_id`, query `GET /status`, enforce
   `height + EXPIRY_MARGIN_BLOCKS < expiry_height`, confirm the model is
   served, and reject `paid > credits`.
2. **Phase 2 — Off-mutex PayWord verification:** If `paid > fetched.paid_units`,
   verify the revealed 32-byte token inside `tokio::task::spawn_blocking` via
   `verify_payword_incremental`. It checks constant-time equality (`ct_eq`)
   against the previous accepted token (or `hash_root` on the first payment)
   and rejects any leap exceeding `MAX_PROXY_PAYWORD_STEP = 1_000`.
3. **Phase 3 — Atomic persist & prepaid reservation:** Re-acquire the mutex,
   persist any newly verified `(paid_units, token)` atomically (mode `0o600`
   temp file + `sync_all()` + rename), verify
   `paid_units >= consumed_units + 1` and remaining credits, and call
   `reserve_prepaid_units(ch, 4)` to atomically reserve `r` units in
   `in_flight_units` against `min(paid - committed, credits - committed, 4)`
   where `committed = consumed_units + in_flight_units`.

### 5.2 RAII `InFlightGuard` Drop Safety

Immediately after `reserve_prepaid_units` succeeds, the handler constructs an
`InFlightGuard { inner, cid, reserved, committed: false }`:

- **Normal completion:** After upstream inference succeeds, the handler
  re-acquires the mutex, calls
  `release_and_settle_units(ch, reserved, Some(est_units))`, sets
  `guard.committed = true`, persists state, and returns
  `x-compute-consumed-units` and `x-compute-request-units`.
- **Error, timeout, cancellation, or panic:** Dropping an uncommitted guard
  attempts `self.inner.try_lock()` and immediately calls
  `release_and_settle_units(ch, reserved, None)`. If the mutex is contended,
  `Drop` spawns a fallback async task (`tokio::spawn`) that awaits
  `inner.lock().await` and releases `reserved`. Thus releasing a reserved slot
  `r` always restores `in_flight_units` exactly:
  $$(\text{inFlight} + r) - r = \text{inFlight}$$
- **Settlement invariant:** Settling `used <= r` after reserving `r` guarantees
  `consumed + used <= paid` and preserves `consumed' + inFlight' <= paid`
  whenever `consumed + inFlight + r <= paid`.

### 5.3 Hardening Constants & Stripped Amplification Fields

| Constant / Action | Value | Protection |
|---|---|---|
| `MAX_PROXY_PAYWORD_STEP` | `1_000` | Caps BLAKE3 sponge steps per HTTP request (bounds CPU DoS) |
| `EXPIRY_MARGIN_BLOCKS` | `60` | Stops serving before expiry so on-chain settlement lands safely |
| `MAX_CHAT_BODY_BYTES` | `262_144` (256 KiB) | Enforced via `DefaultBodyLimit` on provider routes |
| `MAX_CHANNEL_ID_LEN` | `128` | Bounds `x-compute-channel` header parsing |
| Stripped request fields | `n`, `best_of`, `max_completion_tokens` | Prevents multi-sample or alternate-cap amplification beyond `reserved * ai_tokens_per_credit` |

---

## 6. Formal Verification Summary

All four invariants are machine-checked in Lean 4 inside
`fv/PenumbraV2/ComputeOpenRouter.lean` (zero `sorry`s, standard axioms only:
`propext`, `Classical.choice`, `Quot.sound`):

| Theorem | Formal Statement Summary | Guarantees |
|---|---|---|
| `bpe_token_bound_caps_overbilling` | `billableUnits claimed bound = Nat.min claimed bound ∧ billableUnits claimed bound ≤ bound` | Provider cannot bill above the byte-level BPE bound |
| `failover_terminates_within_budget` | `(failover tryProvider maxAttempts candidates).visited ≤ Nat.min maxAttempts candidates.length` | Bounded failover always terminates within attempt and candidate budgets |
| `inflight_guard_release_conserves` | `(releaseSlot (reserveSlot s r) r).inFlight = s.inFlight` | Uncommitted `InFlightGuard::drop` restores `in_flight_units` exactly |
| `inflight_guard_settle_conserves_cap` | `used ≤ r → consumed + inFlight + r ≤ paid → consumed' = consumed + used ∧ consumed + used ≤ paid ∧ consumed' + inFlight' ≤ paid` | Normal settlement never exceeds prepaid units under concurrent requests |

---

## 7. CLI Quickstart

### 7.1 Start the Provider Proxy (`pd compute-provider`)

```bash
pd compute-provider \
  --bind 127.0.0.1:26910 \
  --upstream http://127.0.0.1:11434/v1 \
  --pq-rpc http://127.0.0.1:26657 \
  --provider-id <PROVIDER_ID_HEX> \
  --serve <MODEL_ID_64HEX>=llama3.1:8b \
  --state /var/lib/penumbra/compute-provider-state.json
```

Announce the reachable endpoint once registered:

```bash
pcli pq --rpc http://127.0.0.1:26657 compute set-endpoint \
  --url https://provider.example.com
```

### 7.2 Start the Buyer Gateway (`pcli pq compute gateway`)

```bash
pcli pq --rpc http://127.0.0.1:26657 compute gateway \
  --bind 127.0.0.1:8787 \
  --channel-credits 200 \
  --channel-blocks 43200 \
  --alias llama=<MODEL_ID_64HEX>
```

### 7.3 Send an OpenAI-Compatible Request

```bash
curl -s http://127.0.0.1:8787/v1/chat/completions \
  -H 'content-type: application/json' \
  -d '{
    "model": "llama",
    "max_tokens": 256,
    "messages": [
      {"role": "user", "content": "Explain PayWord micropayments in two sentences."}
    ]
  }'
```

The response includes standard OpenAI JSON plus a `penumbra_gateway` summary
(`provider`, `paid_units`, `claimed_units`, `bound_units`).

### 7.4 Implemented Extensions (C1, C2, Z6, Z7)

- **`pcli pq compute gateway` (`gateway.rs`, `anthropic.rs`, `prepay.rs`):**
  `:cheapest` / `:fastest` routing modifiers, `models: [...]` fallback lists,
  private local EWMA telemetry, automatic failover (`MAX_FAILOVER_ATTEMPTS = 4`),
  client-side SSE streaming (`SseByteCounter` + `OwnedMutexGuard`), upfront
  PayWord prepayment helper (`prepay.rs`), `POST /v1/messages` Anthropic adapter,
  `POST /v1/embeddings`, `GET /v1/models` pricing, `GET /v1/providers`, `GET /health`.
- **`pd compute-provider` (`compute_provider.rs`):**
  RAII `InFlightGuard` (disconnect/panic-safe release & settlement), provider-side
  SSE streaming with `stream_options.include_usage` injection + delta-byte fallback,
  `GET /health`.
- **Verifiable Auditor Engine (`compute_auditor.rs`, `ComputeAuditor.lean`):**
  Pure-integer `compute_drift_ppm`, `QuantTier::{Bf16, Fp8, Q4}` governance caps,
  exact 20%/80% slash/recovery conservation, and `SpeedTier` classification.
