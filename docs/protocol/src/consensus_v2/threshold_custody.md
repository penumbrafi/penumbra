# 67-of-100 Threshold Custody

External L1 bridge custody in Penumbra v2 is separated from validator consensus
into independent `pd custody-node` signer daemons coordinated by a keyless
`pd custody-coordinator`.

## Architecture

- **Keyless coordinator (`pd custody-coordinator`).** Holds zero secret share
  material. Loads a pinned `CustodyOperatorManifest`, fans out signing requests
  with bounded concurrency (`Semaphore(64)`), collects at least `threshold`
  partial signatures (67 of 100 in production), and aggregates the final
  withdrawal signature.
- **Signer daemon (`pd custody-node`).** Holds a single operator's secret share
  (`chmod 0600`, initialized by `pd custody-keygen`), authenticates RPC callers
  via `PENUMBRA_CUSTODY_RPC_TOKEN`, and maintains an `fsync`ed
  anti-equivocation withdrawal ledger (`SignedWithdrawalRecord`).

## Threshold Custody Topology

```mermaid
flowchart LR
    PD["pd simplex-start (Zero Custody Keys)"] --> COORD["Keyless custody-coordinator (Pinned Manifest)"]
    COORD --> S1["custody-node 0 (0600 Share + Ledger)"]
    COORD --> S2["custody-node 1 (0600 Share + Ledger)"]
    COORD --> SN["custody-node n-1 (0600 Share + Ledger)"]
    S1 --> AGG["Aggregate >= t Partial Sigs"]
    S2 --> AGG
    SN --> AGG
    AGG --> L1["Zcash Zakura NU8 WeightedBonsaiVault / Bitcoin TapLeaf"]
```

## Pinned Operator Manifest

The coordinator refuses to operate against unpinned operator sets. Every
deployment binds to a `CustodyOperatorManifest`:

```rust
pub struct CustodyOperatorManifest {
    pub custody_epoch: u64,
    pub backend: String,
    pub network: String,
    pub threshold: usize,
    pub operators: Vec<CustodyOperatorEntry>,
}

pub struct CustodyOperatorEntry {
    pub signer_index: usize,
    pub operator_name: String,
    pub url: String,
    pub bonsai_pk_hex: String,
    pub share_commitment_hex: String,
}
```

Deposit address derivation is subset-invariant for a given `custody_epoch` and
manifest, so any qualifying threshold subset produces the same aggregated
signature under the shared group key.

## Anti-Equivocation Withdrawal Ledger

Before releasing a partial signature for a withdrawal request, each
`pd custody-node` checks its persistent `SignedWithdrawalRecord` ledger:

- An identical replay of a previously signed withdrawal ID returns the stored
  partial signature idempotently on `/partial-sign`.
- A conflicting payload reusing the same withdrawal ID is rejected (`HTTP 409`).
- On `/frost/round2`, repeat calls for an already-signed `withdrawal_id` are
  unconditionally refused (`HTTP 409`), and Round 1 nonces are single-use and
  atomically consumed.
- New records are durably `fsync`ed before the response leaves the daemon.

### Wave 3 Operator & RedPallas FROST Hardening

- **Pinned committee parameters:** `OperatorShareBundle` persists
  `(frost_threshold, total_shares, orchard_ak_hex)` alongside the operator's
  shares. `load_operator_secrets` fails closed on Unix unless the share file has
  no group/world permissions (`mode & 0o077 == 0`), and `Drop` zeroizes
  `bonsai_seed`, `pallas_share`, and `orchard_ak`.
- **Untrusted header rejection:** `handle_signer_frost_round2` resolves
  `ak_bytes` exclusively from the operator's pinned share bundle or
  `PENUMBRA_CUSTODY_ORCHARD_AK_HEX` — never from an unverified
  `x-orchard-ak-hex` header (and rejects mismatches with `HTTP 400`).
- **Threshold invariants:** For anti-equivocation quorum intersection across
  two signing subsets, production deployments must satisfy
  `2 * frost_threshold > n` (e.g. `3`-of-`4` or `67`-of-`100`).
- **RedPallas point validation:** `frost_pallas_binding_factors` binds
  `ak_bytes` and rejects identity points; `sort_and_validate_commitments`
  rejects `share_index == 0` and zero points; `redpallas_verify_sig` rejects
  zero/identity points.
- **Post-quantum Taproot commitment:** `quantum_recovery.rs` commits the PQ
  TapLeaf via consensus-unspendable `OP_FALSE OP_RETURN OP_PUSHBYTES_32 <root>`
  (replacing `OP_DROP OP_NOP1`) and uses canonical Orchard §4.2.3 wide
  reduction for `nk`/`rivk`.

## Zcash NU8 Stake-Weighted Bonsai PQ Custody

For Zcash, `pd` replaces classical threshold keys with **`WeightedBonsaiVault`**
(`zcash_pq_custody.rs`) on **Zakura `v1.9.3` NU8 (`0x42e13092`)**:

- **Consensus-enforced stake quorum:** Each validator's Bonsai public key and
  stake weight are committed directly inside a Zakura NU8 PQ transparent output
  (`tu1...` / `tutest1...`). Spending requires a stake-weighted quorum
  (`>= 2/3`) verified directly by Zcash L1 PQ script consensus — low-stake
  quorums are rejected by consensus (verified live on `zakurad v1.9.3`: `55%`
  low-stake quorum rejected, `70%` high-stake quorum accepted and mined).
- **Zero-FROST upgradeability:** Rotating `custody_epoch` sweeps vault funds
  from one `WeightedBonsaiVault` into the next epoch's vault — or into a future
  PQ-shielded Ironwood MPC pool when available — without ever touching
  classical threshold keys.
- **Legacy FROST migration:** Outbound shielded payouts and intent settlement
  support Ironwood `NoteVersion::V3` (`pq → ironwood` with optional PQ change
  and memo). Legacy FROST DKG is deprecated across `zcli v0.16.2`,
  `zafu v30.2.0`, and `zigner v0.21.0`; existing FROST wallets remain supported
  for migrating out to NU8 Bonsai PQ transparent (`zcli multisig migrate-pq`,
  Zafu, and Zigner).

## L1 Assumption Boundary

Threshold custody protects bridged deposits against compromise of fewer than
`threshold` independent operators. It does **not** eliminate the cryptographic
assumptions of the external L1 asset itself:

- While an external L1 relies on discrete-logarithm signatures, bridged
  representations of that asset remain bounded by the source chain's security
  and threshold signature scheme.
- Native `UM` and in-pool shielded escrows do not depend on `custody-node` or
  any threshold elliptic-curve key.
- Because custody identities, share commitments, and `custody_epoch` are
  versioned in `CustodyOperatorManifest`, threshold backends can be rotated as
  external L1 chains adopt post-quantum signature schemes.

## Coordinator Quorum Privacy

`pd custody-coordinator` computes `custody_merkle_root_hex` strictly from the
full pinned `CustodyOperatorManifest` (never from the responding subset) and
truncates responses to **exact `threshold`** verifiable Bonsai-160 partial
signatures (zero excess-responder count leak).
