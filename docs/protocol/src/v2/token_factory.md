# Permanent Capital & Token Factory

This chapter specifies Penumbra v2's **minimal, attack-hardened permanent
capital formation and community token governance** subsystem. It lets
communities launch fixed-supply shielded tokens, raise permanent capital into a
**keyless community treasury**, and govern that treasury privately without
founder multisigs, arbitrary smart-contract risk, or bank-run vectors.

> **Implementation & Audit Scope:**
> - **Implemented in `penumbra-2`:** The launchpad / Permanent Capital Syndicate
>   charter lives in `crates/pq/consensus-simplex/src/launchpad.rs`;
>   shielded `SyndicateSubscribe`, `SyndicateRedeem`, and snapshot-anchored
>   `CompanyProposalVote` live in `crates/pq/pq-pool/src/pool.rs`; and the
>   fail-closed mainnet governance gate (`enable_token_factory`,
>   `token_factory_create_fee_um`, `token_factory_max_epoch_spend_bps`) lives in
>   `PqGovernanceConfig`.
> - **No external cryptographic audit** has been performed on the token factory
>   or community treasury governance flows.

## Permanent Capital Lifecycle

```mermaid
flowchart LR
    LAUNCH["Charter Launch (10 UM Anti-Spam Fee)"] --> SUB["SyndicateSubscribe"]
    SUB --> TREAS["Keyless Treasury + Shielded Shares"]
    TREAS --> VOTE["Snapshot-Anchored Vote (IndexedNullifierTree)"]
    VOTE --> SPEND["Capped Epoch Spend (<= 2500 bps)"]
    TREAS --> REDEEM["Pro-Rata Redeem"]
```

---

## 1. Minimal Design Philosophy (Explicitly Excluded Attack Surface)

Most DeFi "token + DAO" frameworks accumulate exploit surface from features
communities do not need. Penumbra v2 strips permanent capital formation down to
the smallest formally verifiable core and **explicitly excludes**:

1. **No founder mint keys:** Supply is fixed at genesis (`MintCapability`
   burned); nobody can dilute holders or mint into a voting proposal.
2. **No direct treasury redemption in Permanent Capital mode:** Contributed
   capital in a Permanent Capital Syndicate is **permanent** — eliminating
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
| **Permanent Capital Syndicate** | Contributed quote asset enters the keyless treasury permanently (no treasury redemption) | Uniform-price subscription / IPO rounds allocated from `reserve` | Freely transferable shielded shares on the DEX + pro-rata dividends |
| **Fair-Launch Bonding Curve** | `MintCapability` and curve `LpNft`s burned at launch; fees accrue to keyless treasury | Uniform batch clearing per slot (eliminates block-0 snipers and sandwiches) | Bonding-curve liquidity / DEX pools |

All share assets derive canonical IDs disjoint from native `UM`
(`syndicate_canonical_share_disjoint_from_native`). Bonding-curve tranche
prices use pure-integer Q32.32 `ln`/`exp` arithmetic
(`deterministic_tranche_price`, zero `f64`/`libm` dependency) for bit-for-bit
cross-architecture consensus determinism. Full-share `SyndicateRedeem` must
redeem 100% of remaining quote treasury, and `SyndicateSubscribe` rejects
orphaned `(cur_s == 0, cur_q > 0)` treasuries. Supply strictly obeys:

$$\text{reserve} + \text{circulating} + \text{burned} = \text{total}$$

---

## 3. Keyless Community Treasury & Shielded Governance

Each launched token derives a deterministic **keyless treasury vault** with zero
private key:

$$\text{vault\_id} = \text{BLAKE3\_Sponge}(\text{"penumbra2-token-treasury-v1"},\, \text{token\_id})$$

Holders govern the treasury using `ExternalValueFlow::CompanyProposalVote`:

1. **Snapshot-anchored eligibility (flash-loan & spend-height proof):** A note
   may vote on proposal `id` only if `start_height > 0`,
   `created_height <= start_height`, and — if its spend nullifier is in
   `spent_canonical_nullifiers` — its recorded spend height exists and satisfies
   `spent_h > start_height` (missing height or `spent_h <= start_height` fails
   closed with `NullifierAlreadySpent`). Post-snapshot purchases and borrowed
   tokens carry zero voting weight.
2. **One-vote-per-note nullifiers & supply cap:** Each vote emits a
   domain-separated `vote_nullifier` tracked in `used_vote_nullifiers`, blocking
   double-voting without revealing *which* shareholder voted *how*, and launchpad
   tallies enforce `votes_for + votes_against <= circulating_supply`.
3. **Minimal 4-action treasury whitelist:**
   - `BuybackAndBurn` — spend treasury quote asset to buy and permanently burn
     reserve shares.
   - `ProRataDividend` — declare a fixed per-share dividend (`per_share > 0`);
     deducts only `per_share * eligible_shares` so integer rounding dust stays
     in the treasury.
   - `MilestoneGrant` — release budgeted quote funds to a named recipient /
     escrow milestone.
   - `DelegateOperator` — grant a revocable, scoped operator capability without
     exposing treasury principal.
4. **Cumulative epoch spend cap & timelock:** Total executed treasury outflows
   across *all* proposals in an epoch (measured against the epoch's snapshotted
   `epoch_treasury_base_quote`) are capped by
   `token_factory_max_epoch_spend_bps <= 2_500` (`25%`), preventing
   multi-proposal splitting attacks within one epoch. **Epoch-length caveat:**
   Because a `25%` per-epoch cap compounds, a sustained 51% attacker can drain
   $1 - 0.75^4 \approx 68\%$ of the treasury across 4 consecutive epochs — only
   ~4 hours under the 1-hour testnet epoch (`1,800` blocks). Meaningful
   protection on mainnet requires multi-day or weekly governance epochs.

> **Unlinkable Snapshot Voting:** `CompanyProposalVote` reuses `VotePublic`,
> proving non-membership of the private `spend_nf` inside the proposal's
> depth-32 `IndexedNullifierTree` root (`snapshot_nf_root`) without publishing
> `spend_nullifier`. See
> [R1CS Circuits](./circuits.md#private-governance--lqt-voting).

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

All **21 theorems** compile with zero `sorry`s and standard axioms only
(verified by `fv/PenumbraV2/AxiomCheck.lean`):

**`fv/PenumbraV2/TokenFactoryGovernance.lean` (15 theorems):**
1. `voc_permanent_capital_no_treasury_run` — forbids direct treasury redemption
   and proves issuance grows treasury while conserving share supply.
2. `community_vote_blocks_post_snapshot_flashloan` — rejects notes created
   after or spent before `startHeight`.
3. `treasury_epoch_spend_cap_bounds_51pct_attack` — `maxEpochSpendBps ≤ 2500`
   guarantees `4 * spent ≤ treasury` and `3 * treasury ≤ 4 * remaining`.
4. `token_factory_gate_isolated_and_bounded` — enforces fee floor, spend cap,
   and strict module isolation.
5. `buggy_missing_spent_height_votes_at_height_zero` (regression counterexample)
   — defaulting missing `spent_nullifier_heights` to `0` admits spent notes.
6. `fixed_vote_snapshot_fail_closed_on_missing_or_equal_height` — fails closed
   when spend height is missing or `≤ startHeight`.
7. `buggy_multi_proposal_epoch_split_drains_past_25pct` (regression
   counterexample) — sequential per-proposal 25% checks drain 43.75%.
8. `fixed_cumulative_epoch_spend_cap_bounds_arbitrary_split` — cumulative epoch
   cap guarantees `≥ 75%` survives arbitrary proposal splitting.
9. `buggy_dividend_dust_vaporizes_treasury` (regression counterexample) —
   deducting `quoteReq` loses integer-division dust.
10. `fixed_dividend_exact_conservation_no_dust_loss` — rejects `perShare = 0`
    and preserves exact `treasury' + actual = treasury`.
11. `fixed_vote_tally_bounded_by_circulating_supply` — bounds total vote tallies
    by `circulating_supply`.
12. `buggy_syndicate_orphan_treasury_hijack` (regression counterexample) —
    burning all shares for `< curQ` leaves an orphaned hijackable treasury.
13. `fixed_syndicate_full_redeem_preserves_zero_orphan_invariant` — preserves
    `curS = 0 → curQ = 0` inductively across subscribe and redeem.
14. `buggy_restart_check_before_substate_load_mismatches` (regression
    counterexample) — verifying `state_commitment()` before attaching `da_pins`
    and `gov_registry` bricks node restart.
15. `fixed_restart_full_substate_restore_matches_root` — attaching `compute`,
    `da_pins`, and `gov_registry` before verification reproduces the committed
    root identically.

**`fv/PenumbraV2/LaunchpadConservation.lean` (6 theorems):**
16. `launchpad_buggy_dust_allocation_inflates_nav` (regression counterexample)
17. `launchpad_fixed_allocation_no_nav_inflation`
18. `launchpad_fixed_buyback_conserves_supply`
19. `launchpad_fixed_voc_ipo_conserves_supply`
20. `launchpad_fixed_slot_batch_atomic`
21. `launchpad_fixed_derivative_fee_bounded`

*(Plus `PenumbraV2.PoolDeFi.syndicate_canonical_share_disjoint_from_native` in
`fv/PenumbraV2/PoolDeFi.lean`.)*
