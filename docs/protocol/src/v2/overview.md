# Penumbra v2 (Post-Quantum)

Penumbra v2 (`penumbra-2`) replaces the elliptic-curve and pairing-based
cryptography of `penumbra-1` with a transparent, post-quantum shielded pool and
consensus stack. All arithmetic in the shielded pool operates over the binary
field $\mathbb{F}_{2^{128}}$; all algebraic hashing uses the Vision-4
permutation; all zero-knowledge proofs use the Ligerito polynomial commitment
scheme with a masked-zerocheck honest-verifier zero-knowledge (HVZK) layer and
no trusted setup.

## Layered Stack Overview

```mermaid
flowchart TB
    L1["Binary Field F_2^128 + Vision-4 Permutation"]
    L2["Ligerito HVZK PCS + Masked-Zerocheck Sumcheck + R1CS"]
    L3["Shielded Pool (Notes, Canonical Nullifiers, Tachyon Epoch Acc, eddy-v2)"]
    L4["Simplex BFT + ZODA DA + WOTS+C / Bonsai-160 + PQ4 Transport"]
    L5["QMDB BLAKE3 MMR + Thin Cnidarium JMT Shim"]
    L6["Multi-Chain Bridges (ETH, Arbitrum, BSC, Polkadot, Zcash, BTC, IBC v1)"]

    L1 --> L2
    L2 --> L3
    L3 --> L4
    L4 --> L5
    L5 --> L6
```

## Design Goals

1. **No trusted setup.** Every proof system parameter is derived deterministically
   from the field definition, the Vision-4 constants, and the verifier-synthesized
   R1CS constraint system.
2. **Post-quantum native stack (with explicit IBC v1 boundary).** Native
   `UM`, shielded transfers, governance votes, shielded escrows, Simplex BFT
   consensus votes, and P2P validator transport contain zero discrete-logarithm
   or pairing assumptions. For backwards compatibility with existing Cosmos
   chains, `07-tendermint` IBC v1 headers still use isolated external Ed25519
   signatures via `pd kms-signer` until Cosmos counterparties adopt PQ light
   clients.
3. **Verifiable admission.** Verifiers derive circuit matrices directly from
   public transaction data and enforce an explicit soundness floor via
   `AdmissionPolicy` before accepting any proof.
4. **Constant-time client proving.** Secret-dependent field operations (basis
   decomposition and Itoh–Tsujii inversion) run without secret-dependent
   branches, with volatile zeroization of intermediate witness buffers.
5. **Explicit trust boundaries.** Where `penumbra-2` interacts with external
   chains (`penumbra-1` migration, L1 custody bridges), the protocol isolates
   those assumptions behind fail-closed consensus policies and rolling turnstiles.

## Security Profiles & Admission Policies

Consensus enforces a minimum `SecurityProfile` on every submitted transaction
proof. The verifier maps each profile to a Ligerito `AdmissionPolicy` and
rejects proofs that fall below the policy's floors or exceed the maximum
serialized proof size for their configuration (`max_proof_bytes_for_config`)
prior to deserialization.

| `SecurityProfile` | `AdmissionPolicy` | Ungrinded Queries | Per-Level Floor | Union-Bound / Avg Floor |
|---|---|---:|---:|---:|
| `Classical100` | `Release100` | `121` | `>= 99.0` bits | `>= 97.0` bits |
| `Qrom128` | `Release128` | `155` | `query_bits >= 127.0` bits | `>= 108.0` bits |

Under `Release128`, the gap between the `127.0`-bit per-level query floor and
the `108.0`-bit union-bound and average-case floor reflects the conservative
$\frac{k \cdot n}{2^{128}}$ **classical** proximity-gap loss term over
$\mathbb{F}_{2^{128}}$ for log sizes `16..=20`. Rather than assuming
unconditional 128-bit soundness from a 128-bit field alone,
`AdmissionPolicy::Release128` states and enforces that bound explicitly. The
`Qrom128` enum name is retained for wire/serde compatibility; Fiat-Shamir query
grinding is conservatively halved (`grind_bits / 2`) for Grover resistance, and
a formal QROM BCS proof over $\mathbb{F}_{2^{128}}$ remains an open
external-audit deliverable.

`SecurityProfile::default()` and `PqTxProver::new()` default to `Qrom128`, and
`TxApplyPolicy::mainnet()` rejects `Classical100` unconditionally.
`Classical100` is permitted only under explicit `--unsafe-devnet` / test
fixtures. `AdmissionPolicy::Experimental` (`>= 80.0` bits) is never used for
consensus admission.

## Mainnet Mode (`--mainnet`) Admission Boundary

When `pd` runs in mainnet mode (`TxApplyPolicy::mainnet()`):

- **Proof floor:** Only `Qrom128` (`AdmissionPolicy::Release128`) proofs are
  admitted; `Classical100` is rejected unconditionally.
- **Zero public privileged mints:** `allow_privileged_mints` and
  `allow_unverified_dex_claims` are `false`; public `POST /submit_tx` cannot
  invoke `PoolMigrateIn`, `FrostBridgeMint`, `IbcV1Mint`, or `IbcV2EvmMint`.
- **Experimental DeFi & governance gated off:**
  `allow_experimental_defi_flows` is `false`; `PqGovernanceConfig` gates each
  module independently (`enable_staking_governance`, `enable_dex_auctions`,
  `enable_escrow`, `enable_lending_margin`, `enable_syndicates`,
  `enable_compute_router`, `enable_token_factory` — all default to `false` on
  mainnet). During an emergency pause of `enable_compute_router`, un-hostage LP
  withdrawals (`total_lp_shares > 0`) and consensus-authorized ZODA fraud
  slashing remain active so funds cannot be trapped and repeat offenders cannot
  escape during the exit delay.
- **Off-consensus testnet routes unmounted:** Faucet, launchpad / syndicate token
  factory, margin/chat/tournament, raw Zcash header submission, and background
  Orchard scanning are disabled when `mainnet_mode || is_replicated_p2p`.
- **Key & RPC isolation:** Admin endpoints bind strictly to loopback (or
  require a `>= 8`-char `PENUMBRA_ADMIN_TOKEN` verified via constant-time
  fixed-width BLAKE3 digest comparison, rejecting reverse-proxy headers
  including `x-forwarded-for`, `forwarded`, `cf-connecting-ip`, `x-real-ip`,
  `via`, `x-forwarded-host`, `x-forwarded-proto`, and `true-client-ip`);
  validator consensus signing uses external `pd kms-signer`; L1 threshold
  custody uses isolated `pd custody-node` daemons and a keyless
  `pd custody-coordinator`; CORS wildcard headers are disabled.

## Throughput, Block Caps & Hardware Sizing

Because Ligerito proof generation (`~150–300 ms` per tx) runs client-side,
global throughput is bounded by shared validator **verification CPU**
(`~50 ms` CPU-time per proof) and **ZODA DA bandwidth** (`~99.5 KB/tx` raw).

To keep the validator set accessible on modest hardware while remaining simple
to scale up:

- **Conservative defaults (`64 tx / 8 MiB` per 2 s slot = `32 TPS`):** Comfortably
  served by **4–8 vCPU / 100 Mbps** validators (already ~3–5× higher throughput
  and 2.5× faster finality than `penumbra-1`).
- **One-line cap scaling:** `PENUMBRA_MAX_BLOCK_PQ_TXS` and
  `PENUMBRA_MAX_BLOCK_PQ_BYTES` override the defaults at runtime (surfaced on
  `/status`). On `bkk07` (32 EPYC vCPUs, **single-host simulated 7-validator
  mode** with zero cross-host network RTT or PQ4 transport overhead), raising the
  cap to `256 tx / 32 MiB` sustained **`105.69 TPS`** (`2,145 ok / 0 err`,
  **`19.7%` of the 2 s slot**).
- **Clean congestion spillover:** Excess transactions stay queued for the next
  block rather than triggering Simplex `NullifyVote` loops, while `CheckTx`
  mempool pre-verification spreads proof checking smoothly across the slot.

See [Simplex BFT & ZODA DA](../consensus_v2/simplex_bft.md#block-caps-execution-pipeline--measured-performance)
for the full pipeline architecture, benchmark tables, and state-growth roadmap.

## Cryptographic Boundary

- **Native assets (`UM`) and shielded escrows** rely only on $\mathbb{F}_{2^{128}}$
  arithmetic, Vision-4, BLAKE3, Ligerito PCS, and Bonsai-160 hash-based
  signatures.
- **Migrated and bridged assets** inherit the cryptographic security of their
  source chain up to the point of finalized transfer into `penumbra-2`. For
  `penumbra-1` migration, the rolling turnstile limits how much value can enter
  within a single epoch while `penumbra-1` remains active. See
  [Bridges & Cross-Chain](../consensus_v2/bridges.md) for all four bridge
  architectures and trust boundaries.

## Chapter Map

- [Binary Fields & Vision-4](./binary_fields_vision.md) — $\mathbb{F}_{2^{128}}$ representation, multiplication, inversion, and the Vision-4 permutation and sponges.
- [Ligerito HVZK & Query Grinding](./ligerito_hvzk.md) — masked zerocheck, virtual blinding rows, `eval_rounds` blinding, Fiat-Shamir grinding, and soundness accounting.
- [R1CS Circuits](./circuits.md) — invariants, justifications, witnesses, public inputs, and constraints for transactions, cold-signed spends, and shielded governance/LQT/company votes.
- [Keys, Notes, Memos & Nullifiers](./keys_notes_nullifiers.md) — domain tags, address encoding, fee-tiered encrypted memos, commitment trees, and nullifier semantics.
- [Migration & Rolling Turnstile](./migration_turnstile.md) — `penumbra-1` migration notes, `TxApplyPolicy::mainnet()`, and velocity circuit breakers.
- [Permanent Capital Syndicates & Token Factory](./token_factory.md) — minimal permanent-capital charters, keyless treasuries, snapshot-anchored community voting, and hard `≤ 25%` epoch spend caps.
- [Minimal Kernel & Syndicate Rollups](./minimal_kernel_rollups.md) — actor-risk design, shielded DEX intents & competing JIT solvers, `P2K2`-encrypted margin terms, and sovereign Penumbra Rollups (e.g., Stitches RSI, Compute Market).
- [Syndicate ZK Rollups (SDK)](./syndicate_rollups.md) — `penumbra-rollup-sdk` starting point with copy-pasteable `embroidery_rsi` and `compute_market` ZK examples.
- [Protocol Roadmap (v2.0 → v2.1+)](./roadmap.md) — v2.0 launch gates, v2.1 NOMT + QMDB dual storage engine, commitment-tree scaling, Tachyon bounded nullifiers, and block proof aggregation.
