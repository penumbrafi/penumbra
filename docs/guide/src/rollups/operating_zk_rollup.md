# Operating a ZK Rollup & MPP API

Build, deploy, and operate a **sovereign post-quantum ZK Rollup** settling
directly inside **Penumbra v2 Simplex BFT consensus** — with on-chain ZODA DA,
a keyless shielded vault, censorship-resistant `ForceExit`, **JAM-style
permissionless continuation**, and optional **MPP / HTTP `402`** monetization.

> For the full ABI specification and protocol rationale, see
> [Syndicate Rollup Quickstart](https://protocol.penumbra.fi/v2/voc_rollup_quickstart.html)
> on `protocol.penumbra.fi`.

---

## 1. Run the Live End-to-End Example First

Test the complete live ZK rollup lifecycle against `penumbra2-testnet` in one
command:

```bash
cargo run --offline --release -p penumbra-voc-rollup-sdk --example embroidery_rsi -- \
  --rpc https://pq.penumbra2.rotko.net
```

What this exercises live on-chain:
1. Registers `embroidery-rsi-zk-v3` via Simplex consensus (`P2RL`, `zk_required: true`, `permissionless_fallback_blocks: 2`).
2. Confirms a forged `zk_proof_verified: true` flag without a proof is rejected (`HTTP 400`).
3. Proves and finalizes bonded block `#1` (`~386 ms`, `~260 KB` `ligerito-vm` RV32I HVZK `Release128` proof, instant finality) and verifies `GET /syndicates/rollups/embroidery-rsi-zk-v3/da/1`.
4. Waits 2 idle L1 blocks for `permissionless_fallback_open == true`, syncs `latest_state_words` from L1, proves and finalizes **block `#2` permissionlessly with zero collator key**, and verifies `GET /syndicates/rollups/embroidery-rsi-zk-v3/da/2`.

---

## 2. Write & Register Your Guest Program

You have two ways to author a sovereign RV32I guest under
`PENUMBRA_ROLLUP_VM_ABI_V1`:

- **Pure-Rust RV32I ELF32 binary (recommended for larger apps):** Compile a
  little-endian RV32I ELF32 binary and register it with
  `penumbra_voc_rollup_sdk::zk::register_elf_rollup(...)` (calls
  `Program::from_elf`, lowering `AUIPC` at VM PC and `ECALL`/`EBREAK` → `Halt`,
  rejecting unsupported opcodes fail-closed).
- **Compact `Asm` builder:** Use `penumbra_voc_rollup_sdk::zk::Asm` for tight
  treasury, royalty, SLA, or inbox-vault guests (see
  `embroidery_rsi_zk_program`, `compute_market_zk_program`, and
  `inbox_vault_zk_program`).

### ABI Summary (`PENUMBRA_ROLLUP_VM_ABI_V1`)

- **Memory map:** `HEADER_BASE = 0x1000` (52 `u32` words), `STATE_BASE = 0x1100`,
  `BATCH_BASE = 0x1200`, `ADVICE_BASE = 0x2000` (hidden under `ZkMode::Hvzk`).
- **Registers on halt:** `x0 == 0`, `x10 == 1` (accept),
  `x11..x12 == total_delta_micro`, `x13 == u32::from(has_gov_update)`,
  `x14 == new_consumed_inbox_seq as u32`.
- **Bounds:** `2048` instrs, `4096` power-of-two cycles, `128` state words,
  `256` batch words, `512` advice words, `1 MiB` max `P2RL` envelope.

---

## 3. Bond Collators & Sequence Blocks

1. **Query bond parameters:**
   ```bash
   curl -fsS https://pq.penumbra2.rotko.net/syndicates/rollups/<ROLLUP_ID> | \
     jq '{bond_escrow_pq_addr, bond_denom, vault_pq_addr, aura_primary_collator, permissionless_fallback_open}'
   ```
2. **Join as a bonded collator (`POST /syndicates/rollups/collator`):** Lock a
   real shielded Ligerito note denominated in the syndicate's own share coin
   (`bond_tx_hex`, `bond_note_hex`, `bond_output_index`). Equivocation slashes
   the note immediately back to the syndicate treasury.
3. **Produce ZK blocks (`prepare_zk_rollup_block`):** Proves `ZkMode::Hvzk`
   under `AdmissionPolicy::Release128`, signs the header hash (including
   `consumed_inbox_seq`) with your depth-8 XMSS-lite `PQ-WOTS+C` key, and submits
   to `POST /syndicates/rollups/submit-block`.
4. **Unbond cleanly (`POST /syndicates/rollups/unbond`):** Refunds an
   unslashed collator's share-coin bond once its pending blocks finalize.

---

## 4. Keyless Vault Deposits, DA Verification & Escape Hatch

Every rollup gets an unspendable BLAKE3-derived shielded vault
(`voc_rollup_vault_address(chain_id, rollup_id)`):

- **Deposit into inbox (`POST /syndicates/rollups/deposit`):** Submits a real
  signed L1 `PqTransaction` locking exact `(denom, amount_micro)` into
  `vault_pq_addr`, credits `vault_balances_micro[denom]`, and appends a
  monotonic `RollupInboxEntry` (`seq = 1, 2, ...`).
- **Verify on-chain DA (`GET /syndicates/rollups/:id/da/:height`):** Returns
  proof-verified `batch_words`, `da_blob_hash_hex`, `l1_height`, and the
  Simplex block's `zoda_root_hex`.
- **Censorship-resistant exit (`POST /syndicates/rollups/force-exit`):** If an
  inbox entry (`seq > consumed_inbox_seq`) goes unconsumed past
  `escape_hatch_delay_blocks` (default `100` L1 blocks), anyone can trigger
  `ForceExit` to refund the full amount directly to `sender_pq_addr`.

---

## 5. JAM-Style Permissionless Fallback (Zero Collators Alive)

If all bonded collators stop producing blocks for `permissionless_fallback_blocks`
L1 blocks (default `16`) on a `zk_required: true` rollup:

1. Poll `GET /syndicates/rollups/:id` until `permissionless_fallback_open` is `true`.
2. Read `latest_state_words` (or reconstruct from genesis via `/da/1..=H`) and
   verify `zk_state_root_hex(&words) == rollup.state_root_hex`.
3. Call `prepare_permissionless_zk_block(...)` — **no collator key or signature required**.
4. Submit to `POST /syndicates/rollups/submit-block` with `"permissionless_fallback": true`.
   Governance mutations (`next_program_id_hex`, `next_collators`) are forbidden
   on fallback blocks, and consensus verifies the full `Release128` proof.

> **Browser-WASM self-exit:** Because `ligerito-vm` has zero C FFI or OS-thread
> dependencies and already matches Veil's `pq-wasm` dependency graph, 128-cycle
> fallback/exit proofs can also run inside a browser Web Worker.

---

## 6. Monetize with MPP / HTTP `402`

Use `penumbra_voc_rollup_sdk::mpp` to charge shielded `USDC` / `USDT` / `UM`
(or Tempo TIP-20 `pathUSD`/`USDC` on the same multi-rail `402` header):

- **`intent="charge"`:** One-shot shielded note payments verified against
  `GET /pq/notes?since=<output_pos>&limit=1` with persistent replay blocking.
- **`intent="session"`:** Metered streaming via BLAKE3 PayWord hash chains
  (`~1 µs` per HTTP request, single on-chain settlement at session close).
- **Multi-rail:** Combine `method="penumbra"` and `method="tempo"` via
  `MppServer::issue_multi_rail_charge_header`.
