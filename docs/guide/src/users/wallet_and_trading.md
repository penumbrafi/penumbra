# Wallet, Trading, Voting & Margin

This chapter walks through everyday user flows on **Penumbra v2
(`penumbra2-testnet`)** using the **Veil web UI**
([`https://testnet.penumbra.fi`](https://testnet.penumbra.fi)) and the
client-side post-quantum WASM prover (`pq-wasm`).

---

## 1. Shielded Addresses & Private Memos

- **Addresses (`penumbra21...`):** Every receiving address is a 48-byte
  BIP-350 Bech32m string encoding a diversified `16 B` diversifier and `32 B`
  Vision-4 transmission key (`pk_d`). Use a fresh diversified address per
  counterparty to avoid linkability.
- **Encrypted memos (`P2K2`):** Notes are delivered using fixed-bucket
  (`0` / `512` / `2048` B) **ML-KEM-768 + BLAKE3-AEAD** envelopes bound to the
  receiver's diversifier and `H(ek)` so diversified addresses belonging to the
  same wallet remain cryptographically unlinkable.
- **Cold-signing separation:** Transaction proving supports splitting hot
  zero-knowledge proving from offline spend authorization:
  - Hot prover (`prove_tx_hot_unsigned`) builds the Ligerito HVZK proof
    without holding the spend key `ask`.
  - Cold signer (`sign_spend_auth_cold`) authorizes the spend offline and
    attaches the `spend_auth_proof` bound to the transaction's effect hash.

---

## 2. Private Governance & LQT Voting (Zero `spend_nf` Leakage)

Governance proposals and Liquidity Tournament (LQT) epochs anchor voting
eligibility to a **frozen historical snapshot** (`snapshot_anchor` and
`snapshot_nf_root` captured at proposal/epoch `start_height`):

1. Your wallet derives the note's 12-bit nullifier bucket prefix locally in
   WASM (`pq_derive_nf_prefix12`) — **the full nullifier `spend_nf` is never
   sent over the wire or logged in URL query strings**.
2. Veil fetches the anonymized bucket over `POST`:
   - Protocol governance: `POST /gov/vote-witness-bucket`
   - Liquidity tournament: `POST /lqt/vote-witness-bucket`
3. WASM selects the exact `IndexedNullifierTree` non-membership witness inside
   the returned bucket (`pq_select_nm_witness_from_bucket`) and produces the
   unlinkable vote proof.

> **Eligibility note:** Only delegation notes created **before** a proposal's
> `start_height` and unspent at the snapshot can vote on that proposal. Notes
> acquired after `start_height` receive a clear `HTTP 409` eligibility message.

---

## 3. Shielded Batch DEX & Escrowed JIT Intents

Penumbra v2 pairs its passive concentrated-liquidity **Batch DEX** with
capital-efficient **escrowed JIT intents** (allowing competing off-chain
solvers to fill trades without locking 100% of inventory on-chain):

1. **Submit an intent (`POST /dex/intents/submit`):** Lock `input_amount` of
   `input_denom` in a shielded escrow `PqNote`, specifying `output_denom`,
   `min_output_amount`, and `expiry_height` (`1..=600` blocks).
2. **Fill (`POST /dex/intents/fill`):** Any JIT solver submits a Ligerito HVZK
   transaction delivering `fill_output_amount >= min_output_amount` directly to
   `maker_pq_addr`. Consensus atomically releases the escrowed input note to
   the solver only after the maker's output note finalizes.
3. **Cancel / expire (`POST /dex/intents/cancel`):** Unfilled intents refund
   100% back to `maker_pq_addr`.
4. **Inspect live intents & fills:** `GET /dex/intents`

---

## 4. P2P Isolated Margin Vaults

Penumbra v2 intentionally has **no pooled protocol lending and no ADL**
(auto-deleveraging). Every leveraged position is an isolated peer-to-peer
contract between a borrower and a specific lender offer (`LoanOfferOpen`):

- **Private terms (`MarginTermsEnvelope`):** `{apr_bps, maint_bps,
  window_blocks, nonce}` is encrypted bilaterally with `P2K2` under the
  matched lender's diversified ML-KEM-768 key, bound to `terms_hash` as AAD.
- **Hidden solvency proofs:** Borrowers prove `<p, x> >= maint * (debt +
  accrued_interest)` via client-side Ligerito R1CS proofs without revealing
  plaintext collateral, debt, or exact liquidation price.
- **Liquidation via partial Dutch auctions:** Challenges pin to a winsorized
  TWAP band (resisting single-block wicks). Breached vaults auction off
  collateral descending `0 → 1200 bps` over `40` blocks (restoring open status
  at `>= 115%` collateral/debt), falling back to in-kind collateral seizure by
  the matched lender on expiry.
