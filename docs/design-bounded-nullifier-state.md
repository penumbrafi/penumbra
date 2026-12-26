# Design: bounded nullifier state for Penumbra

Three phases — DA-offload the nullifier set as a soft fork, then launch penumbra-2 as a **new shielded pool coexisting with penumbra-1** (not a chain reset), then a post-quantum migration once primitives are ready. Coexisting pools follow the Zcash Sprout/Sapling/Orchard model: dormant funds stay recoverable, migration is user-initiated, no halt-and-snapshot ceremony.

## Motivation

`penumbra-1` state grows monotonically because every note contributes one permanent nullifier to the tree. On the RPC node behind `penumbra.rotko.net`, the unpruned store carried across from the pre-restart network reached **335 GB / ~34 M keys** by 2026-09-18, driving:

- ~15 h per full `pd migrate prune` on a 32 GB / NVMe box (single-threaded JMT rebuild, O(n log n) per insert — see [`crates/store/cnidarium/src/prune.rs`](https://github.com/penumbrafi/penumbra/blob/main/crates/store/cnidarium/src/prune.rs))
- validator disks growing without bound between restart-forks
- snapshot downloads that scale with lifetime activity rather than active state
- proving-time cost that scales with anchor depth for every spend

Pruning fixes the *disk* symptom for archival nodes but not the *design* one: the nullifier set for a live chain cannot shrink under current consensus rules, because any historical nullifier must remain retrievable so future spends can prove non-membership.

## Ragu / Tachyon in one paragraph

[Tachyon](https://github.com/rotkonetworks/tachyon) replaces the "permanent nullifier set" model with **per-epoch nullifiers** (Poseidon PRF over master key + epoch) and **absence proofs against a rolling anchor** (Poseidon hash chain of stamps + epoch ticks). Wallets maintain a spendable lineage by threading `ArbitraryUnspent` segments proven by a sync service that never holds the note. Stamps aggregate via a PCD tree into a single `StampHeader` whose tachygram set commits many transactions compactly. Net effect: consensus state is bounded by active lineages + a recent-window tachygram set, not by cumulative activity.

See:
- `book/src/nullifiers.md` — epoch-scoped nullifier derivation
- `book/src/anchor.md` — Poseidon anchor chain
- `book/src/proof-tree.md` — full spendable lifecycle
- `book/src/tachygrams.md` — unified consensus rule

## Why this is a new pool, not a chain reset

Every layer of the shielded protocol changes:

| Layer | penumbra-1 pool | penumbra-2 pool (Tachyon) |
| --- | --- | --- |
| Note representation | Sapling/Orchard-derived `(cm, rseed, …)` | `(cm, ψ, nk, mk)` with new payment-key pinning |
| Nullifier | One per note, permanent | Per-epoch, PRF-derived window |
| State commitment | SCT / JMT root over notes+nullifiers | Poseidon anchor chain over stamps |
| Proof system | Groth16 single-shot | PCD tree (`NfDerive` → `SpendableInit` → `SpendableLift` → `SpendBind` → `SpendStamp`) |
| Aggregation | Per-transaction | `MergeStamp` folds independent bundles |
| Wallet compat | continues to work on penumbra-1 pool | new addresses, opt-in migration |

Framing this as a chain reset (halt, snapshot balances, launch a new chain from genesis) doesn't work for a shielded chain. Validators know only note commitments and nullifiers, not balances — the `(commitment, nullifier) → (address, amount)` mapping lives only in wallets. Anyone offline at the halt height would lose access to their shielded balance forever, and empirically a large fraction of shielded funds on any Zcash-style chain sit in cold wallets at any moment.

**The correct shape is coexisting pools, the way Zcash carries Sprout, Sapling, and Orchard in parallel.**

- Both pools live under the same chain, same validator set, same IBC channels. No coordinated halt, no snapshot ceremony, no genesis file.
- Validators run both verifiers. Groth16 stays in `pd`; the Halo2 / Ragu verifier is added. The old nullifier accumulator remains queryable but stops accepting new entries once the pool is frozen for shields-in.
- New activity is authored against the penumbra-2 pool by default (wallets generate new-pool addresses). The old pool is spendable indefinitely.
- **Migration is user-initiated.** A new `PoolMigrate` action consumes a penumbra-1 note and mints an equivalent penumbra-2 note in one transaction, with a proof that spans both pools (burn under the old system, mint under the new). Dormant funds stay recoverable as long as their wallet ever comes back online.
- After a defined period (years, once the remaining penumbra-1 balance is negligible), the old pool can be sunset via a proper hard fork with a public deadline. Any funds not migrated by then are the only ones lost, and the community can decide the cutoff.

**Cost of coexistence:**

- Validators must keep the Groth16 verifier and penumbra-1's nullifier accumulator alive. This is exactly the state-growth problem the design aims to fix — but only for the frozen historical state, so it's bounded, not unbounded.
- The DA-offload work in Phase 1 becomes essential *before* freezing the pool: it turns penumbra-1's nullifier set from a growing JMT into a small compact accumulator (a few KB per epoch + off-chain shards). At current sizes, the frozen penumbra-1 pool would carry a **5–20 GB total DA footprint** — negligible next to the value it protects.
- This actually *reduces* the coordination cost of penumbra-2 substantially. There is no halt, no genesis file, no forced migration deadline. Penumbra-2 launches like any other feature-adding hard fork.

## Scope of work

Non-exhaustive; each is its own tracking issue if this proposal advances.

- **Consensus / core**
  - New nullifier derivation + PRF window as a **new pool** alongside the existing note component (`crates/core/keys`, `crates/core/component/sct`)
  - Anchor chain implementation for the new pool
  - PCD proof-tree circuits on Halo2
  - Sync-service protocol for `ArbitraryUnspent` segments
  - Aggregator role in block production
  - `PoolMigrate` action: cross-pool burn+mint proof (penumbra-1 spend → penumbra-2 output)
- **Node**
  - `pd` state schema gains penumbra-2 substores alongside the frozen penumbra-1 ones
  - DA-backed accumulator (Phase 1) applied to both the frozen penumbra-1 nullifier set and the live penumbra-2 anchor chain
  - `pindexer` schema additions for the new pool
- **Wallet / client**
  - `pcli`, `penumbra-wasm`, viewserver protobufs gain new-pool address types
  - `PoolMigrate` UX flow — surface old-pool balances, one-click migration
  - Wallet keeps working against the old pool indefinitely
- **Governance**
  - Feature-adding hard fork; no halt, no snapshot ceremony
  - Long-term (years) sunset schedule for the old pool decided by governance once its remaining balance is negligible

## Non-goals

- Forcing anyone to migrate by a specific date at launch (the eventual sunset is a governance decision, not a launch condition)
- Bridging privacy across pools — moving old-pool funds to the new pool via `PoolMigrate` breaks lineage by design (any nullifier-scheme change does)
- Deprecating penumbra-1 outright before its remaining balance is negligible

## Alternatives considered

### DA-offloaded nullifier storage (soft-fork path) — likely the better first step

Keep the current note + nullifier primitives. Change what validators are required to store.

Validators keep a **compact accumulator** (e.g. Verkle root, or a sparse Merkle over epochs) that commits to the same nullifier set the current JMT commits to. The raw `(nullifier → epoch)` rows move to a data-availability layer (Celestia, EigenDA, Avail, or a Penumbra-native archival service). At spend time the wallet fetches affected leaves + a membership/absence proof from DA and includes the proof in the transaction. Validators verify the proof against the accumulator, never against a local set.

- **Wins**: validator disk stops growing with nullifier count. New-validator sync no longer means downloading the whole historical set. `pd migrate prune` becomes cheap because there's little left to prune.
- **Costs**: every spend pays DA bandwidth + proof size. Shielded-pool liveness gains a dependency on the DA layer's liveness. Wallets need a DA client (or trust one).
- **Compat**: **plausible as a soft fork** if the accumulator commits to the same set the current JMT commits to — the state-transition rule changes what the *witness* looks like, not the state itself. Existing notes and keys stay valid. No chain reset, no genesis event, no wallet-format migration.
- **Scope estimate**: cnidarium substore swap (JMT → accumulator), a new proof-attachment field on spend actions, a reference DA client, and coordination with a chosen DA layer. Roughly a quarter of the work of a full penumbra-2 launch, and buys the same disk-growth win.

A Tachyon-style rolling-window variant of this (validators keep only recent epochs, an out-of-protocol sync service serves absence proofs for older ones) is a natural follow-on if the DA-offload path proves out.

**Building block: ZODA (commonware `coding`)**

Commonware ships a ZODA (Zero-knowledge Optimized Data Availability — [eprint 2025/034](https://eprint.iacr.org/2025/034)) implementation at ALPHA stability in [`monorepo/coding/src/zoda`](https://github.com/commonwarexyz/monorepo/tree/main/coding). It's a Reed-Solomon + Hadamard-checksum coding scheme exposed as a `PhasedScheme` with the following primitives:

- `encode(namespace, config, data, strategy) -> (Commitment, [StrongShard])`
- `weaken(namespace, config, commitment, index, shard) -> (CheckingData, CheckedShard, WeakShard)`
- `check(config, commitment, checking_data, index, weak_shard) -> CheckedShard`
- `decode(config, commitment, checking_data, shards, strategy) -> Vec<u8>`

The key property for our purpose: **receiving and checking one shard convinces you the whole payload was validly encoded**. Plain Reed-Solomon can't do that — malicious shards look fine individually but reconstruct differently depending on which subset you use. ZODA's commitment plus Fiat-Shamir'd checksum forecloses that class of attack, so a shard's inclusion in the commitment is a full-payload correctness statement, not just a "this shard hashes to X" statement.

**Mapping to nullifier DA-offload**

Per-epoch, the pool's newly-published nullifiers are ZODA-encoded and the `Commitment` becomes the epoch's on-chain accumulator (Poseidon-hashed into the consensus state root). Shards live off-chain (gossip network, archival nodes, or a DA layer like Celestia).

- A **spend** attaches: the epoch it's spending against + a set of `CheckedShard`s (or an opening derived from them) proving the wallet's queried nullifier is absent from that epoch's commitment. Validators verify the shards via `check` against the on-chain commitment — no local nullifier set needed.
- **New validators** sync by downloading commitments only (O(#epochs), a few KB each). Historical shards are pulled lazily.
- **Aggregation** across epochs uses the same primitive: multiple epoch commitments hash into a rolling anchor.

Because ZODA is a real crate under active development (part of commonware's protocol stack — same code base as their consensus and broadcast primitives), this stops being research and starts being an integration task. Rough scope: define the per-epoch nullifier chunk format, wire `commonware-coding` into `cnidarium` as a new substore, add a spend-side witness attachment field, and design the consensus rule that binds shard verification to the accumulator.

**Performance envelope**

- **New-node state sync**: *faster*. Downloading the accumulator is O(depth), not O(#nullifiers). No 335 GB catch-up.
- **Per-block verification**: marginally *slower*. Merkle/Verkle proof verification is ~100 µs – few ms per spend vs a µs-scale local lookup; unnoticeable next to the zk-proof verification already on the critical path.
- **Wallet scanning for received notes**: *unchanged*. Scanning is over note commitments, not nullifiers.
- **Per-spend construction**: *slower* by ~100–500 ms end-to-end while the wallet fetches affected leaves + proofs from DA. Amortized to near-zero for an active wallet.
- **Cold wallet resurrection**: one-time cost proportional to lineage depth. Real, but pays only once per wallet reactivation.
- **Failure modes**: shielded-pool liveness now depends on DA liveness. Mitigate with multiple backends + timeouts. Light clients that fetch proofs via an RPC cannot be lied to (proofs verify against the consensus accumulator), but availability is only as good as the RPC.

### Other options

1. **Continue pruning periodically.** Works for disk, doesn't fix unbounded growth or the per-prune outage. 15 h prune windows scale with tree size.
2. **Parallelize JMT rebuild.** Real project (per-prefix subtree builds + merge). Cuts prune time, doesn't touch growth.
3. **Add an `--fast-copy` prune mode that skips rebuild.** Cheapest disk win, but loses the correctness insurance that today's rebuild provides.
4. **Do nothing.** Growth compounds; each additional restart-fork gets more expensive to coordinate.

### Choosing between the two paths

The DA-offload soft fork fixes state growth. Ragu additionally fixes proof cost, adds aggregation, and shortens the spendable lineage — wins that a soft fork cannot deliver. The full penumbra-2 launch is only worth its coordination cost if those additional wins are what the network actually needs. If the answer is "we just want validators to stop growing forever," the soft-fork path is enough and should be preferred.

**One hard trigger for penumbra-2**: any change to the proving system — Groth16 → PCD tree, a different verifier equation, a new circuit family that replaces the existing action proofs — forces a chain reset. Existing shielded notes committed to penumbra-1's verification key; there is no in-place path that lets validators verify proofs from a scheme whose verifier no longer runs. Ragu's PCD tree is exactly this kind of change, so the moment its adoption is on the roadmap, penumbra-2 is unavoidable regardless of any other design choice. Conversely: any option that keeps Groth16 + the current circuits stays inside the soft-fork envelope.

## Long-term sequencing

Not one big-bang migration. Three phases with independent decision points.

### Phase 1 — DA-offload nullifiers (soft fork, months)

Wire the `commonware-coding` ZODA scheme into `cnidarium` as a new substore that replaces the nullifier column families with a per-epoch encoded chunk + commitment. Validators keep only the commitments; shards live off-chain. Spend actions gain a witness-attachment field carrying the checked shards proving absence. No note-format change, no proving-system change, no wallet migration. Stops disk growth, keeps sovereignty, keeps Groth16.

### Phase 2 — penumbra-2 pool on Halo2 + Ragu/Tachyon (feature-adding hard fork, 12–18 months)

A new shielded pool goes live alongside penumbra-1. Same chain, same validator set, same IBC. No halt, no snapshot, no genesis file. Design changes bundled into the one release:

- **Proving system: Halo2 (IPA or KZG universal) for the new pool.** Groth16 stays for penumbra-1 spends. Halo2 kills per-circuit trusted setup permanently for new development. Drops ~100 MB of proving keys from client bundles, enabling real mobile/browser wallets. Local benches on `zakura-orchard` (a Zcash Orchard fork on Halo2 k=11 with the `orbits` feature) measure a 1-action prove at **~83 ms on 8 threads / ~493 ms single-threaded** on modern CPU — dramatic wallet-UX improvement vs Penumbra-1's current 1–2 s native / 3–10 s in-browser spend prove.
- **State model: Ragu / Tachyon in the new pool.** Per-epoch PRF nullifiers, Poseidon anchor chain, PCD proof tree, `ArbitraryUnspent` sync-service segments, `StampHeader` aggregation. Nullifier state bounded by active lineages + recent-window tachygrams, not lifetime activity.
- **Cross-pool migration action.** `PoolMigrate` burns a penumbra-1 note and mints an equivalent penumbra-2 note in one transaction, proving both sides. Wallets can migrate at their own pace; dormant funds stay recoverable indefinitely.
- **DA layer: kept.** ZODA integration from Phase 1 carries forward as the substrate for both frozen-pool storage and the new-pool tachygram sets/archival shards.

This is the "make Penumbra fast, cheap to run, and small to ship" release — without asking anyone to be online at a specific block height.

### Phase 3 — Post-quantum Tachyon pool (2–4 years, after Phase 2 stabilizes)

Ragu/Tachyon in Phase 2 is **not** post-quantum. Halo2 (both IPA and KZG variants) reduces to discrete log and is broken by Shor; Pallas-curve note encryption (DH) and signatures (RedDSA) are equally vulnerable. Phase 3 introduces **a third pool** with PQ-secure primitives, coexisting with the previous two, once the primitives are production-ready and the wider Zcash/Tachyon ecosystem has moved:

- **Proving system:** Halo2 → Plonky3-class FRI (hash-based, PQ-secure). PLONKish arithmetization ports forward from Phase 2 with modest rework, which is why doing Halo2 first is strictly cheaper than jumping directly to FRI.
- **Note encryption:** ECDH on Pallas → ML-KEM (Kyber).
- **Signatures:** RedDSA → ML-DSA (Dilithium) or FALCON.
- **Commitments:** Pedersen on Pallas → hash-based (Poseidon over a prime field is already PQ-safe as a hash, so the tachygram/anchor commitments themselves survive).

The point of doing Phase 2 first: shipping Ragu on Halo2 lets us prove out the state model, aggregation, and sync-service protocol against a mature proving system, without simultaneously depending on FRI tooling that hasn't been battle-tested at production scale. **Post-quantum comes after Tachyon works.**

Migration between the Halo2 pool and the PQ pool follows the same `PoolMigrate`-style pattern used for the penumbra-1 → penumbra-2 transition: burn under one pool's rules, mint under the other's, with a proof that spans both. Wallets migrate at their own pace.

### Why this ordering

- Phase 1 buys immediate operational relief (disk, snapshot, prune-time) with the smallest possible governance ask.
- Phase 2 launches the new state model as a coexisting pool — no halt, no ceremony, just a feature-adding hard fork. Users migrate on their own timeline.
- Phase 3 is opportunistic: it fires when PQ primitives are ready, not before. Skipping Phase 2 to jump straight to a PQ Ragu launch would triple the risk (unproven proving system + unproven state model + unproven PQ primitives, all at once) for no operational win over doing them in sequence.

Each phase is independently valuable and independently reversible-in-scope. Committing to Phase 1 does not commit the network to Phase 2. Committing to Phase 2 does not commit to Phase 3. Old pools stay spendable throughout; the only forced deprecation is whatever governance eventually decides for legacy pools once their remaining balance is negligible.

## Open questions

- Does the Tachyon spec support delegated / view keys with the same threat model as penumbra-1?
- Trusted-setup story for the PCD circuits — do they compose cleanly onto Halo2 or does this force a new proving system?
- Genesis allocation policy for held/unclaimed positions (LP, delegated, in-flight IBC)
- Governance: is a chain-reset acceptable to the current validator set, and who publishes the resulting binary + genesis?

## Not a commitment

Filing this to make the design tradeoff explicit and give the community a place to argue about it. No engineering time is committed by Rotko or anyone else on the strength of this issue alone.

---

*Would live at: https://github.com/penumbrafi/penumbra/issues*
