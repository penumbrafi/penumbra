# Minimal Financial Kernel & Syndicate Rollups

Penumbra v2 keeps its L1 consensus state machine **minimal, deterministic, and
oracle-free**. Complex domain logic, proprietary pricing engines, experimental
ML verification, and external credit underwriting live **outside** L1 consensus
inside competing actors or **Penumbra Rollups** operated by **Permanent Capital
Syndicates**, so bugs or bad debt remain strictly isolated to the actor that
accepted the risk.

---

## 1. The Actor-Risk Principle

| Layer | Responsibility | Who Bears Risk? |
|---|---|---|
| **Penumbra v2 L1** | Shielded notes (`P2K2` + cold `spend_auth_proof`), multi-asset conservation, batch DEX, P2P vault settlement, Token Factory / Syndicate treasuries, generic PayWord channels, ZODA DA (`DaPin`) | **Zero L1 bad debt** — zero ADL, zero synthetic PnL, zero ML oracles |
| **Competing Solvers & Fillers** | Cross-chain fast-bridge fills (`fast_bridge`) and Just-In-Time (JIT) DEX intent fills (`/dex/intents`) | **Solver inventory** — fronts capital off-chain and prices reorg / execution risk |
| **Syndicate Rollups (Penumbra Rollups)** | Simplex-consensus ZK rollups (`ligerito-vm` RV32I HVZK `Release128`, ELF32 loader, ZODA DA, keyless vault + inbox/escape hatch, JAM-style permissionless fallback) | **That Syndicate's vault only** — net settlement deltas capped to backed reserves |

---

## 2. Shielded DEX Intents & Competing JIT Solvers

Rather than forcing 100% of market-making capital to sit idle on-chain,
Penumbra v2 pairs its passive batch-clearing DEX with **escrowed intents**:

1. **Submit (`POST /dex/intents/submit`):** A maker locks `input_amount` of
   `input_denom` in a shielded escrow `PqNote` via a real Ligerito HVZK proof
   and specifies `output_denom`, `min_output_amount`, and `expiry_height`
   (`1..=600` blocks).
2. **Compete & Fill (`POST /dex/intents/fill`):** Any off-chain JIT solver
   (e.g., market makers, arb desks, or solver syndicates) submits a real
   Ligerito HVZK transaction delivering `fill_output_amount >= min_output_amount`
   directly to `maker_pq_addr`.
3. **Atomic Release:** Only after the maker's output note finalizes in a
   Simplex block does consensus release the escrowed input note to
   `solver_pq_addr` and record `improvement_bps` on the solver leaderboard.
4. **Cancel / Expiry (`POST /dex/intents/cancel`):** Unfilled intents refund
   `input_amount` directly to `maker_pq_addr` on maker cancel or after
   `expiry_height`.

Inspect live open intents, recent fills, and solver competition via
`GET /dex/intents`.

---

## 3. Minimal P2P Isolated Margin Kernel

- **No pooled protocol lending, no ADL:** Every leveraged vault matches
  directly against specific lender offers (`LoanOfferOpen`).
- **Client-side Ligerito R1CS solvency proofs (`vault_circuit.rs`):** Borrowers
  prove `<p, x> >= maint * (debt + accrued_interest)` over $\mathbb{Z}_{\ge 0}$
  bound to Vision-4 `(vault_cm, terms_hash)` without revealing plaintext
  collateral, debt, APR, or exact liquidation price to validators.
- **Bilateral `P2K2`-encrypted terms (`MarginTermsEnvelope`):** Borrowers
  encrypt `{apr_bps, maint_bps, window_blocks, nonce}` under the matched
  lender's diversified ML-KEM-768 encapsulation key bound to `terms_hash` as
  AEAD AAD (`encrypt_margin_terms_p2k2` / `decrypt_margin_terms_p2k2`).
- **Winsorized TWAP band & Partial Dutch Auctions:** Challenges pin to a
  volume-weighted winsorized TWAP band resisting single-block wicks; breached
  vaults liquidate via descending-price partial Dutch auctions (`0 -> 1200 bps`
  over 40 blocks, restoring open status at `>= 115%` collateral/debt), falling
  back to in-kind collateral seizure by the matched lender on expiry.
- **Atomic close + DEX profit claim:** `MarginPositionClose` composes cleanly
  with `DexSwapClaim` inside a single Ligerito HVZK transaction while capping
  vault payout strictly to locked collateral.

---

## 4. Syndicate Rollups (Simplex-Consensus ZK Rollups)

Any **Permanent Capital Syndicate** launched via Token Factory can operate as
a sovereign **post-quantum ZK Rollup** settling directly inside Penumbra v2
Simplex BFT consensus (see [Syndicate ZK Rollups (SDK)](./syndicate_rollups.md)):

- **L1 anchors & consensus execution (`P2RL`):** `RegisterRollup`,
  `SubmitBlock`, `DepositInbox`, and `ForceExit` run as Simplex-consensus L1
  transactions inside `pq_txs` with `SyndicateRollupStore::commitment()` anchored in
  `evm_qmdb` (`consensus/syndicate_rollups_root`) under `app_state_root`.
- **100% ZK validity proofs + ELF32 guests:** Every rollup block is verified
  on L1 via `ligerito-vm` (RV32I + HVZK + `AdmissionPolicy::Release128`,
  `~360–415 ms` prove, `~260 KB` proof, instant finality). Optimistic
  challenge mode is removed, and wire `zk_proof_verified` flags are ignored.
  Guests can be compiled as standard little-endian RV32I ELF32 binaries
  (`Program::from_elf`).
- **On-chain ZODA DA, keyless vault & escape hatch:** Verified `batch_words`
  are ZODA erasure-coded into `SimplexBlockHeader.zoda_root` and served via
  `GET /syndicates/rollups/:id/da/:height`. Deposits lock into a keyless
  BLAKE3-derived vault (`rollup_vault_address`); finalized
  `SettlementDelta`s disburse real shielded `PqNote`s strictly when backed;
  unconsumed inbox deposits (`consumed_inbox_seq`) can be refunded via
  `ForceExit` after `escape_hatch_delay_blocks`.
- **JAM-style permissionless continuation:** After
  `permissionless_fallback_blocks` idle L1 blocks on a `zk_required` rollup,
  anyone can sync `latest_state_words` (or replay `/da/1..=H`) and advance the
  rollup with a valid `LigeritoRv32i` proof and zero collator key (governance
  mutations disabled on fallback).
- **Blast-radius guarantee:** Even a complete bug inside a Syndicate Rollup
  cannot mint unbacked `UM`, halt Simplex consensus, hijack unapproved upgrades,
  or touch another Syndicate's vault.
