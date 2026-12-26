# Permanent Capital & Token Factory

This chapter specifies Penumbra v2's **minimal, attack-hardened permanent
capital formation and community token governance** subsystem. It lets
communities launch fixed-supply shielded tokens, raise permanent capital into a
**keyless community treasury**, and govern that treasury privately without
founder multisigs, arbitrary smart-contract risk, or bank-run vectors.

> **Implementation & Audit Scope:**
> - **Implemented in `penumbra-2`:** The launchpad / VOC permanent-capital
>   charter lives in `crates/pq/consensus-simplex/src/launchpad.rs`;
>   shielded `SyndicateSubscribe`, `SyndicateRedeem`, and snapshot-anchored
>   `CompanyProposalVote` live in `crates/pq/pq-pool/src/pool.rs`; and the
>   fail-closed mainnet governance gate (`enable_token_factory`,
>   `token_factory_create_fee_um`, `token_factory_max_epoch_spend_bps`) lives in
>   `PqGovernanceConfig`.
> - **No external cryptographic audit** has been performed on the token factory
>   or community treasury governance flows.

---

## 1. Minimal Design Philosophy (Explicitly Excluded Attack Surface)

Most DeFi "token + DAO" frameworks accumulate exploit surface from features
communities do not need. Penumbra v2 strips permanent capital formation down to
the smallest formally verifiable core and **explicitly excludes**:

1. **No founder mint keys:** Supply is fixed at genesis (`MintCapability`
   burned); nobody can dilute holders or mint into a voting proposal.
2. **No direct treasury redemption in Permanent Capital mode:** Like the 1602
   VOC joint-stock charter, contributed capital is **permanent** — eliminating
   oracle-manipulation NAV drains and bank-run death spirals. Holders exit by
   trading shares on the Penumbra DEX at market price.
3. **No arbitrary treasury execution:** The keyless treasury executes only a
   small, whitelisted action enum (no arbitrary external calls, no reentrancy,
   no upgradeable proxy risk).
4. **No unbounded single-epoch drains:** A hard protocol cap (`≤ 25%` per epoch)
   limits blast radius even under a hostile 51% token-holder takeover.

---

## 2. Charter Modes & Supply Conservation

Communities choose between two minimal charters at launch (after burning an
anti-spam creation fee `token_factory_create_fee_um >= 10 UM`):

| Charter Mode | Capital Behavior | Price Discovery | Liquidity Exit |
|---|---|---|---|
| **Permanent Capital (`voc`)** | Contributed quote asset enters the keyless treasury permanently (no treasury redemption) | Uniform-price subscription / IPO rounds allocated from `reserve` | Freely transferable shielded shares on the DEX + pro-rata dividends |
| **Fair-Launch Bonding Curve** | `MintCapability` and curve `LpNft`s burned at launch; fees accrue to keyless treasury | Uniform batch clearing per slot (eliminates block-0 snipers and sandwiches) | Bonding-curve liquidity / DEX pools |

All share assets derive canonical IDs disjoint from native `UM`
(`syndicate_canonical_share_disjoint_from_native`), and supply strictly obeys:

$$\text{reserve} + \text{circulating} + \text{burned} = \text{total}$$

---

## 3. Keyless Community Treasury & Shielded Governance

Each launched token derives a deterministic **keyless treasury vault** with zero
private key:

$$\text{vault\_id} = \text{BLAKE3\_Sponge}(\text{"penumbra2-token-treasury-v1"},\, \text{token\_id})$$

Holders govern the treasury using `ExternalValueFlow::CompanyProposalVote`:

1. **Snapshot-anchored eligibility (flash-loan proof):** A note may vote on
   proposal `id` only if `created_height <= start_height` and it was not spent
   before `start_height`. Post-snapshot purchases and borrowed tokens carry zero
   voting weight.
2. **One-vote-per-note nullifiers:** Each vote emits a domain-separated
   `vote_nullifier` tracked in `used_vote_nullifiers`, blocking double-voting
   without revealing *which* shareholder voted *how*.
3. **Minimal 4-action treasury whitelist:**
   - `BuybackAndBurn` — spend treasury quote asset to buy and permanently burn
     reserve shares.
   - `ProRataDividend` — declare a fixed per-share dividend claimable by
     holders of the snapshot asset.
   - `MilestoneGrant` — release budgeted quote funds to a named recipient /
     escrow milestone.
   - `DelegateOperator` — grant a revocable, scoped operator capability without
     exposing treasury principal.
4. **Hard epoch spend cap & timelock:** Total executed treasury outflows per
   epoch are capped by `token_factory_max_epoch_spend_bps <= 2_500` (`25%`),
   guaranteeing at least **`75%`** of permanent capital survives any single-epoch
   governance capture.

---

## 4. Protocol Governance Gate & Threat Model

`enable_token_factory` defaults to `false` on mainnet inside
`PqGovernanceConfig` (isolated from `enable_compute_router`, `enable_escrow`,
and `enable_lending_margin`):

| Parameter | Default | Protocol Bound | Purpose |
|---|---:|---:|---|
| `enable_token_factory` | `false` | `bool` | Fail-closed activation / emergency pause |
| `token_factory_create_fee_um` | `10_000_000` (10 UM) | `>= 10_000_000` | Anti-spam token/charter creation burn |
| `token_factory_max_epoch_spend_bps` | `2_500` (25%) | `1..=2_500` | Bounds single-epoch 51% treasury drain |

| Attack Vector | Mitigation |
|---|---|
| Founder rug / hidden mint | `MintCapability` burned at launch; immutable `total` supply |
| Bank-run / oracle NAV drain | Permanent Capital mode forbids direct treasury redemption; dust allocations (`qty = 0`) rejected |
| Block-0 sniping / sandwiching | Uniform batch clearing per slot (all fills clear at one price) |
| Flash-loan governance takeover | Snapshot-anchored `CompanyProposalVote` rejects `created > start_height` and `spent < start_height` |
| Double voting | Per-proposal `vote_nullifier` enforced in consensus state |
| 51% single-epoch treasury drain | Hard `≤ 25%` per-epoch spend cap (`3 * treasury <= 4 * remaining`) |
| Arbitrary contract exploit | Fixed 4-action treasury whitelist only |
| Token-factory spam | Mandatory `>= 10 UM` burn fee on creation |

---

## 5. Machine-Checked Lean 4 Verification

All **10 theorems** compile with zero `sorry`s and standard axioms only
(verified by `fv/PenumbraV2/AxiomCheck.lean`):

**`fv/PenumbraV2/TokenFactoryGovernance.lean` (4 theorems):**
1. `voc_permanent_capital_no_treasury_run` — forbids direct treasury redemption
   and proves issuance grows treasury while conserving share supply.
2. `community_vote_blocks_post_snapshot_flashloan` — rejects notes created
   after or spent before `startHeight`.
3. `treasury_epoch_spend_cap_bounds_51pct_attack` — `maxEpochSpendBps ≤ 2500`
   guarantees `4 * spent ≤ treasury` and `3 * treasury ≤ 4 * remaining`.
4. `token_factory_gate_isolated_and_bounded` — enforces fee floor, spend cap,
   and strict module isolation.

**`fv/PenumbraV2/LaunchpadConservation.lean` (6 theorems):**
5. `launchpad_buggy_dust_allocation_inflates_nav` (regression counterexample)
6. `launchpad_fixed_allocation_no_nav_inflation`
7. `launchpad_fixed_buyback_conserves_supply`
8. `launchpad_fixed_voc_ipo_conserves_supply`
9. `launchpad_fixed_slot_batch_atomic`
10. `launchpad_fixed_derivative_fee_bounded`

*(Plus `PenumbraV2.PoolDeFi.syndicate_canonical_share_disjoint_from_native` in
`fv/PenumbraV2/PoolDeFi.lean`.)*
