# Penumbra Rollup Quickstart (Permanent Capital Syndicates)

Build a **sovereign, multi-sequencer post-quantum Penumbra Rollup** for your
**Permanent Capital Syndicate** by implementing a single Rust trait
(`VocStateMachine`) — **zero L1 hard forks, zero L1 governance bloat, and zero
oracle risk to Penumbra L1**.

> **API note:** Canonical HTTP routes live under `/syndicates/rollups/*`
> (with legacy `/voc/rollups/*` aliases mounted identically). The SDK crate
> keeps the name `penumbra-voc-rollup-sdk` for compatibility.

---

## 1. The 3-Layer Stack

```mermaid
flowchart TB
    App["Your Business Logic (`impl VocStateMachine`) — Stitches RSI, Compute Market, Guilds, Games"]
    SDK["`penumbra-voc-rollup-sdk` — Aura Rotation, PQ-WOTS+C Sigs, DA Hashing, Fraud Watcher"]
    L1["Penumbra v2 L1 Minimal Kernel — Simplex 500ms Finality, ZODA DA, Shielded Treasury Cap"]
    App --> SDK --> L1
```

| Layer | What You Get Out of the Box |
|---|---|
| **Your `VocStateMachine`** | Deterministic state struct, custom transactions (`type Tx`), custom governance rules, optional `next_program_id_hex` / `next_collators` outputs |
| **`penumbra-voc-rollup-sdk`** | Bonded PQ-WOTS+C (`ligerito-wots`) depth-8 XMSS-lite collator keys, Polkadot-style Aura slot rotation + async-backing fallback, independent watcher replay + automatic `/voc/rollups/challenge` |
| **Penumbra v2 L1** | Shared 500 ms finality, equivocation slashing, finalization-gated self-sovereign upgrades, and hard blast-radius cap (`disbursed + pending + deltas <= treasury_escrow_cap_micro`) |

> **Stage-2 Execution Upgrade (`jar` / PolkaVM):** Because `VocStateMachine`
> already pins `program_id_hex`, `da_blob_hash_hex`, and `state_root_hex`,
> rollups can later compile their STF to PVM (`javm`), add a ~5 ms basic-block
> `trace_root` + ~62 ms / 129 KB Ligerito grand-product memory proof, and verify
> disputes via ~500 µs single-block ELVES spot-checks.

---

## 2. The Trait (Your Starting Point)

```rust
pub trait VocStateMachine: Clone + Serialize + DeserializeOwned + Send + Sync {
    type Tx: Clone + Serialize + DeserializeOwned + Send + Sync;
    type Error: Display;

    fn rollup_id(&self) -> &str;
    fn slug(&self) -> &str;
    fn voc_token_id(&self) -> &str;
    fn program_id_hex(&self) -> String;
    fn treasury_escrow_cap_micro(&self) -> u64;

    /// Pure deterministic STF re-executed by every collator & watcher.
    fn apply_batch(&mut self, txs: &[Self::Tx]) -> Result<BatchOutcome, Self::Error>;
}
```

Return `BatchOutcome { settlement_deltas, next_program_id_hex, next_collators }`
— Penumbra L1 executes payouts and activates `next_program_id_hex` /
`next_collators` **strictly once the block passes `challenge_window_blocks`
unchallenged**.

---

## 3. Two Reference Examples

### Example 1 — Embroidery RSI Guild (`examples/embroidery_rsi.rs`)

- Paid digitizing orders (`80%` treasury revenue / `20%` royalty `SettlementDelta` to active RSI champion author).
- Self-sovereign RSI governance: promotes a new champion automatically iff `eval_score_bps >= active_score_bps + 100` (emits `next_program_id_hex` with zero L1 voting).
- Loads the real latest champion ID from `stiches-vault/rsi_champions/`.

```sh
cargo run --offline -p penumbra-voc-rollup-sdk --example embroidery_rsi -- \
  --rpc https://pq.penumbra2.rotko.net
```

### Example 2 — Compute Market (`examples/compute_market.rs`)

- Moves all AI compute marketplace state **off Penumbra L1**: GPU host registry, model pricing, PayWord settlement with SLA TTFT discounts, and experimental quality-drift slashing (20% auditor bounty paid strictly from the Compute Market syndicate's own capped treasury).
- Self-sovereign router policy upgrade via `next_program_id_hex`.

```sh
cargo run --offline -p penumbra-voc-rollup-sdk --example compute_market -- \
  --rpc https://pq.penumbra2.rotko.net
```

---

## 4. Why L1-Anchored Aura + Syndicate Share-Coin Bonds?

- **Aura beats nested BFT for most syndicate rollups:** Penumbra L1 Simplex
  already provides 500 ms BFT finality. L1-anchored Aura slot rotation
  (`active[H % k]`, fallback `(H + 1) % k`) stays live with even **1 surviving
  collator** instead of halting when `>= 1/3` reboot.
- **Permissionless bonded joining & unbonding in the syndicate's own share coin:**
  `GET /syndicates/rollups/:id` (alias `/voc/rollups/:id`) exposes
  `bond_escrow_pq_addr`, `bond_denom`, and `bond_asset_id_hex`. Permanent
  collators lock a real shielded Ligerito note denominated in that syndicate's
  **own share coin** via `POST /syndicates/rollups/collator` (`bond_tx_hex`,
  `bond_note_hex`, `bond_output_index`), giving them direct equity skin in the
  game in the syndicate they sequence. Equivocation or fraud challenges sweep
  the slashed share-coin note back to the syndicate's treasury (or challenger);
  honest collators exit cleanly via `POST /syndicates/rollups/unbond` once
  their pending blocks finalize.
- **Minimal L1 boundary:** Penumbra L1 intentionally stops at this settlement
  cap and syndicate share-coin bond escrow boundary rather than rebuilding full
  appchain frameworks (such as Commonware, Sovereign SDK, or Polkadot / JAM).

## 5. Minimal Cross-Rollup Messaging (Planned XCM-Lite)

Future rollup-to-rollup and L1-to-rollup composability follows an **XCM-lite**
design — borrowing Polkadot XCM's typed sovereign-origin model without nested
`MultiLocation` paths, weight auctions, or HRMP choreography:

- **`Transfer`** *(live today via `SettlementDelta`)* — pay `(asset, amount)`
  from the syndicate's capped treasury to a shielded `PqAddress`.
- **`Swap`** *(planned)* — route a treasury trade directly through Penumbra's
  Batch DEX / JIT solvers (for example, auto-buying back a syndicate's share
  coin with service revenue).
- **`SendToRollup`** *(planned)* — transfer `(asset, amount, payload_hash)`
  into another rollup's L1 inbox (for example, Stitches RSI paying a Compute
  Market syndicate atomically on L1).
- **`Inbox` (`consumed_inbox_seq`)** *(planned)* — monotonic L1 → Rollup queue
  of `(seq, asset, amount, memo)` that rollup blocks must consume in order so
  collators cannot silently censor inbound deposits or messages.

## 6. Machine Payments Protocol (MPP / HTTP 402)

`penumbra_voc_rollup_sdk::mpp` adds drop-in support for the **Machine Payments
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

## 7. Inspecting Live Rollups

```sh
curl -s https://pq.penumbra2.rotko.net/syndicates/rollups | jq
```
