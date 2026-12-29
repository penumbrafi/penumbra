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
| **Syndicate Rollups (Penumbra Rollups)** | App-specific rollups (e.g., Stitches RSI, Compute Market, gaming/poker rollups) | **That Syndicate's treasury only** — net settlement deltas capped to deposited reserves |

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

## 4. Syndicate Rollups (Penumbra Rollups) & Generic PayWord Channels

Any **Permanent Capital Syndicate** launched via Token Factory can operate as
a sovereign Penumbra Rollup settling on Penumbra v2:

- **L1 anchors:** share token (`share_asset_id`), keyless shielded treasury,
  snapshot-anchored voting (`CompanyProposalVote`, bound to cold
  `spend_auth_proof`), DEX liquidity, and optional encrypted DA (`DaPin`).
- **Rollup / off-L1 execution:**
  - *Example — Stitches RSI:* tracks custom orders, artisan royalties,
    membership credentials, and fulfillment disputes on its own state machine.
  - *Example — Compute Market:* runs `modgrad-router`, dynamic PropAMM curves,
    and experimental inference auditing off-L1, paying GPU hosts over generic
    **3-variant Shielded PayWord Channels** (`Open / Settle / Refund`).
- **Blast-radius guarantee:** Even a complete failure inside a Syndicate Rollup
  cannot mint unbacked `UM`, halt Simplex consensus, or touch another
  Syndicate's treasury.
