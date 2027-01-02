# Penumbra Syndicate ZK Rollups (SDK)

Build a **sovereign, post-quantum ZK Rollup** settling inside **Penumbra v2
Simplex BFT consensus** — **zero L1 hard forks, zero L1 governance bloat, zero
oracle risk to Penumbra L1, and unstoppable JAM-style permissionless liveness**.

Every rollup block is proved in **`ligerito-vm`** (binary-field RV32I + HVZK +
`AdmissionPolicy::Release128`, `~360–415 ms` prove, `~260 KB` proof, **instant
finality**). Legacy optimistic challenge mode has been removed completely.

---

## 1. The 3-Layer ZK Rollup Stack

```mermaid
flowchart TB
    App["Your Guest Program (RV32I ELF32 or `Asm`) — Stitches RSI, Compute Market, Vaults, Games"]
    SDK["`penumbra-rollup-sdk` — `ligerito-vm` HVZK Prover, Aura Rotation, PQ-WOTS+C Sigs, MPP/HTTP 402"]
    L1["Penumbra v2 L1 Consensus — `P2RL` Simplex BFT, `Release128` Verifier, ZODA DA, Keyless Vault & Inbox"]
    App --> SDK --> L1
```

| Layer | What You Get Out of the Box |
|---|---|
| **Your RV32I guest** | Compiled little-endian RV32I ELF32 (`Program::from_elf`) or hand-assembled `Asm` executing deterministically against `PENUMBRA_ROLLUP_VM_ABI_V1` |
| **`penumbra-rollup-sdk`** | Client-side `ligerito-vm` HVZK `Release128` proving (`prepare_zk_rollup_block` / `prepare_permissionless_zk_block`), depth-8 XMSS-lite `PQ-WOTS+C` collator keys, Aura slot rotation, DA sync, and MPP/HTTP `402` |
| **Penumbra v2 L1** | Simplex consensus `P2RL` execution, `Release128` proof verification (instant finality), ZODA erasure-coded DA (`zoda_root` + `/da/:height`), keyless shielded vault, monotonic L1→Rollup inbox + timeout `ForceExit`, equivocation slashing, and permissionless fallback continuation |

---

## 2. Simplex Consensus Execution (`P2RL`) & On-Chain ZODA DA

Rollup state transitions are **real Simplex BFT L1 transactions**, not RPC-local
sidecar mutations. Every transaction rides inside `pq_txs` prefixed with the
4-byte magic **`P2RL`** (`ROLLUP_CONSENSUS_TX_MAGIC`):

- `RollupConsensusTx::RegisterRollup` — registers a ZK rollup, binds its
  `program_id_hex`, genesis root, vault rules, `escape_hatch_delay_blocks`, and
  `permissionless_fallback_blocks`.
- `RollupConsensusTx::SubmitBlock { input, zk_proof_bytes }` — verifies the
  `LigeritoRv32i` HVZK `Release128` proof inside consensus, finalizes the block
  immediately, disburses backed shielded notes from the keyless vault, and
  archives proof-verified DA `batch_words`.
- `RollupConsensusTx::DepositInbox` — atomically applies a real signed L1
  `PqTransaction` locking notes into the rollup's keyless vault and appends a
  1-indexed `RollupInboxEntry`.
- `RollupConsensusTx::ForceExit` — refunds a matured unconsumed inbox deposit
  directly to the depositor's shielded `PqAddress`.

**Security & DA guarantees:**
- **Zero trust in wire flags:** Consensus requires `zk_proof_bytes: Some(...)`,
  unconditionally zeroes `input.zk_proof_verified = false`, and sets it **only**
  after `verify_rollup_zk_proof(..., AdmissionPolicy::Release128)` succeeds.
- **Pre-auth DoS gate:** `POST /syndicates/rollups/submit-block` rejects
  missing `zk_proof_b64` immediately (`HTTP 400`), and checks Aura slot leader,
  height, roots, `program_id`, `consumed_inbox_seq`, and the 528 B `PQ-WOTS+C`
  signature (or fallback window + statement sanity check) **before** decoding
  up to 1 MiB or gossiping into Simplex.
- **On-chain ZODA DA:** Every finalized ZK block's `batch_words` rides inside
  the Simplex block `da_payload` (erasure-coded into
  `SimplexBlockHeader.zoda_root`), is retained on-chain via
  `GET /syndicates/rollups/:id/da/:height` (bounded to `MAX_RECENT_DA_BATCHES = 256`),
  and `SyndicateRollupStore::commitment()` is committed into `evm_qmdb`
  (`consensus/syndicate_rollups_root`) under `SimplexBlockHeader.app_state_root`.

---

## 3. Keyless Shielded Vault, Monotonic Inbox & Escape Hatch

Each rollup gets a canonical keyless shielded vault address derived via
`rollup_vault_address(chain_id, rollup_id)`:

- **Cryptographically unspendable directly:** `diversifier` and `spend_tag`
  come from domain-separated BLAKE3 hashes with no `Vision4(ivk || d)`
  preimage. No collator, admin, or validator holds a spend key for the vault.
- **Funded deposits (`POST /syndicates/rollups/deposit`):** Atomically verifies
  and applies a real L1 `PqTransaction` locking exact `(denom, amount_micro)` to
  `vault_pq_addr`, credits `vault_balances_micro[denom]`, and enqueues a
  monotonic `RollupInboxEntry` (`seq = 1, 2, ...`).
- **Strict conservation:** On finalization, each `SettlementDelta` disburses a
  real shielded `PqNote` **only** when `vault_balances_micro[denom]` covers it
  (deducting immediately). When `require_funded_vault: true`, underfunded
  payouts are rejected outright with `VaultBalanceInsufficient`.
- **Censorship-resistant escape hatch (`POST /syndicates/rollups/force-exit`):**
  If collators ignore or censor an inbox deposit (`seq > consumed_inbox_seq`)
  past `deposited_l1_height + escape_hatch_delay_blocks` (default **`100`** L1
  blocks), anyone can trigger `ForceExit` to refund the full amount as a
  shielded note back to `sender_pq_addr`.

---

## 4. JAM-Style Permissionless ZK Fallback & Browser-WASM Self-Exit

Because Syndicate Rollups derive **safety entirely from the `LigeritoRv32i`
proof** (collator bonds only govern fast-path ordering and equivocation
slashing), rollups cannot be permanently halted even if **100% of bonded
collators disappear**:

1. **Fast path (`l1_height < last_l1_height + permissionless_fallback_blocks`, default `16`):**
   Only bonded Aura primary/fallback collators (`active[H % k]`, fallback
   `(H + 1) % k`) can author blocks. Double-signing slashes the collator's
   share-coin bond immediately.
2. **Permissionless fallback (`l1_height >= last_l1_height + permissionless_fallback_blocks`):**
   **Anyone** can read `latest_state_words` from `GET /syndicates/rollups/:id`
   (or reconstruct state from genesis via `/da/1..=H`), verify
   `zk_state_root_hex(&words) == state_root_hex`, prove a valid `LigeritoRv32i`
   HVZK `Release128` transition using `prepare_permissionless_zk_block(...)`,
   and submit it with `"permissionless_fallback": true` and **zero collator key
   or signature**.
   - Governance mutations (`next_program_id_hex`, `next_collators`) are
     **forbidden** on fallback blocks.
   - Pre-mempool rate limiting and `build_rollup_vm_statement` sanity checks
     block spam from entering Simplex consensus.
3. **Browser-WASM self-exit path:** `ligerito-vm`'s entire dependency graph
   (`ligerito`, `ligerito-binary-fields`, `rand`, `serde`, `sha2`, `hex`,
   `thiserror`) is pure Rust and already compiles into Veil's `pq-wasm`
   (`wasm32-unknown-unknown`). A 128-cycle HVZK `Release128` exit block proof
   (`~360–415 ms` native, `~260 KB`) can be generated inside a browser Web
   Worker in a few seconds with zero CLI or collator cooperation.

---

## 5. RV32I Guest ABI (`PENUMBRA_ROLLUP_VM_ABI_V1`) & ELF32 Loader

### Memory Map & Limits

| Region | Base Addr | Description |
|---|---|---|
| **Header** (RO) | `0x1000` | `52` `u32` words (`0x1000..0x10d0`) constructed independently by L1 and prover |
| **State** (RW) | `0x1100` | `prev_state_words` → `new_state_words` (same length, committed via `zk_state_root`) |
| **DA Batch** (RO) | `0x1200` | `batch_words` (committed via `zk_da_blob_hash`, stored in ZODA DA & `/da/:height`) |
| **Private Advice** (RO) | `0x2000` | Private witness words hidden under `ZkMode::Hvzk` |

Key header offsets from `HEADER_BASE` (`x1`):
- `0x00..0x24`: `height`, `total_delta_micro`, `remaining_cap_micro`,
  `state_len`, `batch_len`, `deltas_len`, `prev_inbox_seq` (`0x24`)
- `0x28..0x48`: `HDR_OFF_DELTAS_HASH` (8 words)
- `0x48..0x68`: `HDR_OFF_GOV_HASH` (8 words)
- `0x68..0x88`: `HDR_OFF_RECIP_HASH` (8 words, full 256-bit lock when `deltas.len() == 1`)
- `0x88..0xa8`: `HDR_OFF_DENOM_HASH` (8 words, full 256-bit lock when `deltas.len() == 1`)
- `0xa8`: `HDR_OFF_NEW_INBOX_SEQ`
- `0xac`: `HDR_OFF_INBOX_COUNT`
- `0xb0..0xd0`: `HDR_OFF_INBOX_HASH` (8 words over consumed `RollupInboxEntry` slice)

**Register ABI:**
- Initial: `x1 = HEADER_BASE`, `x2 = STATE_BASE`, `x3 = BATCH_BASE`, `x4 = ADVICE_BASE`, all others `0`.
- Final (enforced by L1): `x0 == 0`, `x10 == 1` (accept), `x11 == total_delta_lo`, `x12 == total_delta_hi`, `x13 == u32::from(has_gov_update)`, `x14 == new_consumed_inbox_seq as u32`.

**Protocol bounds:** `2048` instructions, `4096` power-of-two cycles, `128`
state words, `256` batch words, `512` advice words, `1 MiB` max proof / `P2RL`
envelope.

### Pure-Rust RV32I ELF32 Loader

Syndicate developers can compile standard little-endian RV32I ELF32 binaries
and load them directly into `ligerito-vm` with zero extra dependencies:

- `Program::from_elf(elf_bytes)` — parses the executable `PT_LOAD` segment,
  lowers `AUIPC` to full-width `Lui` at the instruction's VM PC, maps
  `ECALL`/`EBREAK` → `Instr::Halt`, inserts a `JAL` trampoline if
  `e_entry > p_vaddr`, and rejects unsupported opcodes (compressed `RVC`, `M`,
  byte/halfword loads/stores, CSRs) fail-closed.
- `penumbra_rollup_sdk::zk::register_elf_rollup(...)` — registers a Syndicate
  ZK Rollup directly from an ELF32 byte slice.

---

## 6. Reference Examples

### Example 1 — Embroidery RSI Guild (`examples/embroidery_rsi.rs`)

Runs the full live ZK rollup flow against `embroidery-rsi-zk-v4`:
- Demonstrates MPP (`HTTP 402`) `method="penumbra", intent="charge"`.
- Registers the rollup in Simplex consensus (`permissionless_fallback_blocks: 2`).
- Confirms a forged `zk_proof_verified: true` bypass is rejected (`HTTP 400`).
- Proves & finalizes bonded block `#1` (`~386 ms`, `~260 KB` HVZK `Release128`, exact 20% royalty floor + 256-bit recipient/denom/gov lock + champion promotion) and verifies `GET /da/1`.
- Waits 2 idle L1 blocks for `permissionless_fallback_open == true`, syncs `latest_state_words` from L1, proves & finalizes **block `#2` permissionlessly with zero collator key**, and verifies `GET /da/2`.

```sh
cargo run --offline --release -p penumbra-rollup-sdk --example embroidery_rsi -- \
  --rpc https://pq.penumbra2.rotko.net
```

### Example 2 — Compute Market & Inbox Vault Programs (`examples/compute_market.rs`, `src/zk.rs`)

- **`compute_market_zk_program`:** enforces strict SLA drift slashing inside
  RV32I (if `measured_drift_ppm > max_drift_ppm`, payout MUST be `0` and
  `deltas.len() == 0`), paired with MPP PayWord streaming sessions.
- **`inbox_vault_zk_program`:** consumes L1→Rollup inbox deposits strictly in
  order (`new_inbox_seq == prev_inbox_seq + 1`), locks `payout <= deposit`,
  locks 256-bit denom & governance, and emits `x14 = new_inbox_seq`.

```sh
cargo run --offline --release -p penumbra-rollup-sdk --example compute_market -- \
  --rpc https://pq.penumbra2.rotko.net
```

---

## 7. Why L1-Anchored Aura + Syndicate Share-Coin Bonds?

- **Aura beats nested BFT for most syndicate rollups:** Penumbra L1 Simplex
  already provides fast BFT finality. L1-anchored Aura slot rotation
  (`active[H % k]`, fallback `(H + 1) % k`) stays live with even **1 surviving
  collator** — and permissionless ZK fallback keeps the rollup live even with
  **0** surviving collators.
- **Permissionless bonded joining & unbonding in the syndicate's own share coin:**
  `GET /syndicates/rollups/:id` exposes `bond_escrow_pq_addr`, `bond_denom`,
  and `bond_asset_id_hex`. Permanent collators lock a real shielded note
  denominated in that syndicate's share coin via
  `POST /syndicates/rollups/collator` (`bond_tx_hex`, `bond_note_hex`,
  `bond_output_index`). Equivocation sweeps the slashed note back to the
  treasury; honest collators exit cleanly via
  `POST /syndicates/rollups/unbond`.

---

## 8. Minimal Cross-Rollup Messaging (XCM-Lite)

Borrowed from Polkadot XCM's typed sovereign-origin model without nested
`MultiLocation` paths, weight auctions, or HRMP choreography:

- **`Transfer`** *(live today via `SettlementDelta`)* — disburse real shielded
  `(asset, amount)` notes from the rollup's keyless vault to a `PqAddress`.
- **`Inbox` (`consumed_inbox_seq`)** *(live today via `/deposit` + `/force-exit`)* —
  monotonic L1 → Rollup queue of `(seq, sender, denom, amount, memo)` bound to
  `HDR_OFF_INBOX_HASH` and `x14` inside the guest proof, with timeout escape hatch.
- **`Swap`** *(planned)* — route a treasury trade directly through Penumbra's
  Batch DEX / JIT solvers (e.g., auto-buying back a syndicate's share coin).
- **`SendToRollup`** *(planned)* — transfer `(asset, amount, payload_hash)`
  into another rollup's L1 inbox atomically on L1.

---

## 9. Machine Payments Protocol (MPP / HTTP 402)

`penumbra_rollup_sdk::mpp` adds drop-in support for the **Machine Payments
Protocol (MPP / HTTP `402 Payment Required`)** via `method="penumbra"` — zero
accounts, zero API keys, and zero L1 consensus changes:

- **`method="penumbra", intent="charge"` (one-shot payments):**
  Servers respond `402` with `WWW-Authenticate: Payment id="...", realm="...",
  method="penumbra", intent="charge", request="<base64url>"` specifying
  `amount`, `currency` (`USDC`, `USDT`, `TAZ`, `UM`, etc.), and a shielded
  `recipient` (`penumbra2_...`). Clients pay a real shielded `PqNote` and retry
  with `Authorization: Payment <base64url>`. `MppServer::verify_charge_header`
  verifies finalized commitment inclusion via
  `GET <rpc>/pq/notes?since=<output_pos>&limit=1`, blocks replays, and returns
  a `Payment-Receipt` header.
- **`method="penumbra", intent="session"` (metered streaming via PayWord):**
  Clients open one BLAKE3 PayWord hash chain (`MppPaywordClient`) and advance
  the revealed preimage monotonically per HTTP request.
  `MppServer::verify_session_header` verifies each step in **~1 µs** via
  `O(delta)` hashing (`penumbra_pq_pool::compute::chain_hash`) and settles
  on-chain once when closing the session.
- **Multi-rail by default (`method="penumbra"` + `method="tempo"`):**
  `MppServer::issue_multi_rail_charge_header` and `parse_www_authenticate`
  handle comma-separated `Payment` challenges, letting a syndicate API offer
  `method="penumbra"` right alongside `method="tempo"` (or `stripe`) on the
  same `402` response. Unmodified Tempo MPP agents pay TIP-20 `pathUSD`/`USDC`
  (`TransferWithMemo`) on Tempo while a competing solver fronts shielded funds
  into Penumbra (~500 ms) — and shielded Penumbra users can pay external
  `method="tempo"` APIs privately via `PrivateTempoProxyIntent`.
- **Commonware-native Tempo Finality Light Client (`/bridge/tempo/*`):**
  Because Tempo runs Commonware Simplex with DKG resharing under a constant
  96-byte BLS12-381 `MinSig` network identity, `pd` verifies Tempo's **134-byte
  finality certificates** in two BLS pairings (~1.5 ms, zero Beacon sync
  committees) and accepts both **native TIP-20 `TransferWithMemo` receipt MPT
  proofs** and **`PenumbraV2BridgeVaultV2` EIP-1186 storage proofs**, settling
  `fast_bridge` solvers canonically via `/bridge/tempo/{status,register-claim,header,prove-deposit}`.

---

## 10. Activity-Gated Settlement Pacing

Off-chain collators use the pure, deterministic `SettlementPolicy` evaluator
(`evaluate_settlement_policy` in `crates/pq/consensus-simplex/src/syndicate_rollup.rs`)
to decide when to settle pending L2 transactions into an L1 `SubmitBlock` without
wasting proof slots on empty blocks or stalling under fee spikes.

### Policies (`SettlementPolicy`)

| Mode | Behavior |
|---|---|
| `EveryBlock` | Settle every L1 block (`SettleActivity` when `pending_l2_txs > 0`, otherwise `SettleHeartbeat`). |
| `EveryNBlocks { interval }` | Settle once `elapsed >= interval` L1 blocks since `last_settled_l1_height` (or immediately if `interval == 0`); otherwise `SkipIntervalWait`. |
| `OnActivity { min_interval_blocks, max_idle_blocks }` | Activity-gated pacing with minimum spacing, amortized fee deferral, and bounded-latency heartbeat override. **Default for `stitches-rsi`: `OnActivity { min_interval_blocks: 3, max_idle_blocks: 30 }`.** |

`SettlementPolicy::validate()` rejects `EveryNBlocks { interval: 0 }`,
`OnActivity { min_interval_blocks: 0, .. }`, and inverted idle bounds
(`max_idle_blocks < min_interval_blocks`).

### Decisions (`SettlementDecision`)

- `SkipNoActivity` — no pending L2 transactions (`pending_l2_txs == 0`); prevents empty L1 settlement blocks under `OnActivity`.
- `SkipIntervalWait` — fewer than the configured interval / `min_interval_blocks` have elapsed (`elapsed = l1_height.saturating_sub(last_settled_l1_height)`).
- `SkipFeeDeferred` — proving slot price exceeds the amortized per-tx budget (`current_prove_slot_price_um as u128 > (max_fee_per_l2_tx_um as u128).saturating_mul(pending_l2_txs as u128)`) while `max_fee_per_l2_tx_um > 0` and `elapsed < max_idle_blocks`.
- `SettleActivity` — settle pending L2 activity immediately.
- `SettleHeartbeat` — settle on periodic cadence (`EveryBlock` / `EveryNBlocks`) or as a bounded-latency override under `OnActivity` once `elapsed >= max_idle_blocks` (overriding fee deferral).

### Formal Verification

The pacing state machine is mirrored in Lean 4 at `fv/PenumbraV2/RollupPacing.lean`
(`PenumbraV2.RollupPacing`) with three axiom-clean theorems:

- `on_activity_no_empty_blocks` — `pending = 0` always yields `skipNoActivity`.
- `on_activity_bounded_latency` — `pending > 0` and `l1Height - lastSettled ≥ maxIdle` always yield `settleHeartbeat`.
- `on_activity_fee_defer_only_below_idle` — `skipFeeDeferred` implies `l1Height - lastSettled < maxIdle`.

---

## 11. Ethereum Stage-2 Compliance & DA Fee Tank

| L2BEAT Stage-2 Criterion | Status in Penumbra v2 |
| :--- | :--- |
| Mandatory ZK validity proof on every block | **Satisfied** (`!zk_proof_verified -> Err`) |
| Censorship-resistant `ForceExit` escape hatch | **Satisfied** (disjoint `pending_inbox_escrow_micro`) |
| Permissionless ZK continuation fallback | **Satisfied** (`DEFAULT_PERMISSIONLESS_FALLBACK_BLOCKS = 16`) |
| Mandatory >= 30-day program upgrade exit window | **Satisfied when configured** (`program_upgrade_delay_blocks >= STAGE2_PROGRAM_UPGRADE_DELAY_BLOCKS = 1_296_000`; `is_stage2_compliant()`) |
| Zero external multisig backdoor | **Satisfied** |

Each rollup carries a dedicated `fee_tank_um` ledger (strictly disjoint from
`pending_inbox_escrow_micro` and `settled_vault_balances_micro`) charged via
`debit_submit_block_fee(rollup_id, l1_da_bytes, &fee_market)` so `SubmitBlock`
pays the full 2D L1 fee (`prove_slots` + `da_kib`) without ever endangering
user `ForceExit` solvency.

---

## 12. HTTP API Reference

All routes are served exclusively under `/syndicates/rollups/*`:

| Method & Path | Purpose |
|---|---|
| `GET /syndicates/rollups` | List all registered ZK rollups + `l1_height` + `bond_escrow_pq_addr` |
| `GET /syndicates/rollups/:id` | Rollup state, `vault_pq_addr`, `vault_balances_micro`, `consumed_inbox_seq`, `next_inbox_seq`, `escape_hatch_delay_blocks`, `permissionless_fallback_blocks`, `permissionless_fallback_open`, `latest_state_words`, `da_heights` |
| `GET /syndicates/rollups/:id/da/:height` | Fetch proof-verified DA `batch_words`, `da_blob_hash_hex`, `l1_height`, and `zoda_root_hex` |
| `POST /syndicates/rollups/register` | Submit `RollupConsensusTx::RegisterRollup` through Simplex consensus |
| `POST /syndicates/rollups/submit-block` | Submit `RollupConsensusTx::SubmitBlock` (bonded Aura or `permissionless_fallback: true`) verified under `Release128` |
| `POST /syndicates/rollups/deposit` | Submit `RollupConsensusTx::DepositInbox` locking a shielded L1 note into the keyless vault |
| `POST /syndicates/rollups/force-exit` | Submit `RollupConsensusTx::ForceExit` refunding a matured unconsumed inbox entry |
| `POST /syndicates/rollups/collator` | Bond a share-coin shielded note and join as a collator |
| `POST /syndicates/rollups/unbond` | Unbond an unslashed collator and refund its share-coin bond |

```sh
curl -s https://pq.penumbra2.rotko.net/syndicates/rollups | jq
```
