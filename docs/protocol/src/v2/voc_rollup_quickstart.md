# VOC Sovereign Rollup Quickstart (`penumbra-voc-rollup-sdk`)

Build a **sovereign, multi-sequencer post-quantum rollup** on top of Penumbra v2
by implementing a single Rust trait (`VocStateMachine`) — **zero L1 hard forks,
zero L1 governance bloat, and zero oracle risk to Penumbra L1**.

---

## 1. The 3-Layer Stack

```mermaid
flowchart TB
    App["Your Business Logic (`impl VocStateMachine`) — RSI, Compute DAO, Guilds, Games"]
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

### Example 2 — Compute Market DAO (`examples/compute_market.rs`)

- Moves all AI compute marketplace state **off Penumbra L1**: GPU host registry, model pricing, PayWord settlement with SLA TTFT discounts, and experimental quality-drift slashing (20% auditor bounty paid strictly from the Compute DAO's own capped treasury).
- Self-sovereign router policy upgrade via `next_program_id_hex`.

```sh
cargo run --offline -p penumbra-voc-rollup-sdk --example compute_market -- \
  --rpc https://pq.penumbra2.rotko.net
```

---

## 4. Inspecting Live Rollups

```sh
curl -s https://pq.penumbra2.rotko.net/voc/rollups | jq
```
