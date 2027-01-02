# R1CS Circuits

This chapter specifies the shielded transaction circuit
(`STATEMENT = b"penumbra2-tx-v2"`) and non-spending private governance,
liquidity-tournament, and permanent-company voting.

Constants:

- `TREE_DEPTH = 32` — depth of the Vision-4 note commitment Merkle tree
  ($2^{32} = 4.29\text{B}$ leaves) and depth-32 `IndexedNullifierTree` (IMT)
  backing unlinkable snapshot voting.
- `SUM_BITS = 72` — bit width of per-asset integer balance accumulators (prevents
  overflow when summing up to 255 64-bit values).
- Domain separators `D_ASK..D_VOTE` are defined in
  [Keys, Notes, Memos & Nullifiers](./keys_notes_nullifiers.md).

## Circuit Dataflow

```mermaid
flowchart TB
    PUB["Public Inputs (anchor, nf, cm, external_flow)"]
    WIT["Private Witness (note, merkle_path, ask, nk)"]
    MERKLE["Depth-32 Vision-4 Merkle Inclusion"]
    NF["Nullifier Derivation (D_NF)"]
    BAL["72-Bit Value Conservation"]
    COMP["Decoupled Companion Proofs (spend_auth_proof, eddy_circuit)"]
    PROOF["Single Ligerito Release128 Proof"]

    PUB --> MERKLE
    WIT --> MERKLE
    WIT --> NF
    PUB --> NF
    WIT --> BAL
    PUB --> BAL
    MERKLE --> PROOF
    NF --> PROOF
    BAL --> PROOF
    COMP -.->|"Bound via tx_effect_hash"| PROOF
```

## Shielded Transaction Circuit

The circuit shape depends **only** on `TxPublic`: the anchor, the count of
spends, the count and public metadata of votes, the count of outputs, the
public external value items, and the asset-slot count `n_slots`.

### Invariants

1. **Ownership.** Every spent note and every voting note is committed under a
   diversified public key `pk_d` derived from the prover's secret spending
   material `(ask, nk)`.
2. **Inclusion.** Every spent note and every voting note exists as a leaf in the
   depth-32 Vision-4 note commitment tree rooted at the public `anchor`.
3. **Uniqueness.** Each spend reveals a deterministic nullifier `nf` bound to
   `(nk, cm)`. Each vote reveals a deterministic proposal-scoped nullifier
   `nf_vote` bound to `(nk, scope, cm)`.
4. **Value conservation.** For every asset type appearing in spends, outputs, or
   public `external_flows`, the integer sum of inflows equals the integer sum of
   outflows with no 64-bit or 72-bit overflow.
5. **Privacy.** Note amounts, asset identifiers, note openings, Merkle paths,
   diversified keys, and asset-to-slot assignments remain private witnesses.

### Local Justification

- Bit constraints $b(b + 1) = 0$ ensure every amount lies in $[0, 2^{64})$ and
  every selector bit lies in $\{0, 1\}$.
- Every Merkle path bit $p_j \in \{0, 1\}$ orders children via
  $L = \text{cur} + p_j(\text{cur} + \text{sib})$ and
  $R = \text{cur} + \text{sib} + L$ before applying Vision-4 MMO compression.
- Per-slot integer addition checks that the carry-out bit at index `SUM_BITS`
  is zero, preventing wraparound modulo $2^{72}$.

### Global Justification

- The consensus pool rejects any `anchor` not present in the bounded FIFO window
  `anchor_history` (`MAX_VALID_ANCHORS = 256`).
- The consensus pool rejects duplicate spend nullifiers against
  `spent_canonical_nullifiers` and duplicate vote nullifiers against
  `used_vote_nullifiers`.
- Because `pk_d` is 256 bits (`[F; 2]`), binding `nf` to `(nk, cm)` prevents
  birthday collisions across distinct key sets from minting two nullifiers for
  the same note commitment.

### Public Inputs

1. `anchor: [F; 2]` — note commitment tree root.
2. `nullifiers: Vec<[F; 2]>` — one spend nullifier per spent note.
3. `spend_auth_comms: Vec<[F; 2]>` — one blinded spend-authorization commitment
   `Vision4(D_AUTH_COMM, ak, r_auth)` per spent note and per non-spending vote
   (spends first, then votes).
4. `outputs: Vec<[F; 2]>` — one note commitment per created output note.
5. Public external value items `items: Vec<{ asset, amount, inflow }>`, folded
   in as verifier-known constants.
6. Public vote descriptors `votes: Vec<VotePublic>`, each containing:
   - `scope: u64` — proposal or gauge epoch scope (`COMPANY_VOTE_SCOPE_BASE ^ proposal_id` for company votes).
   - `anchor: Digest` — proposal/epoch-specific `snapshot_anchor` Merkle root.
   - `snapshot_nf_root: Digest` — depth-32 `IndexedNullifierTree` root at
     snapshot creation (proves unspent-before-start in zero knowledge without
     publishing `spend_nullifier`).
   - `allowed_assets: Vec<Digest>` — non-empty eligible asset ID set.
   - `power: u64` — note amount / voting weight.
   - `nullifier: Digest` — proposal-scoped vote nullifier (`nf_vote`).
7. `n_slots: usize` — upper bound on distinct asset types balanced in the
   transaction.

### Private Witnesses

- **Hot prover** (for each spend and vote, `SpendWitness` / `VoteWitness` — **zero `ask`**):
  - Viewing-only key material: `ak: [F; 2]`, `nk: [F; 2]`.
  - Auth blinding randomizer: `auth_randomizer: [F; 2]`.
  - Note fields: `asset: [F; 2]`, `amount` (64 bits), `d: F`, `rseed: [F; 2]`.
  - Merkle opening: `position` (32 bits), `siblings: [[F; 2]; 32]`.
- **Cold signer** (separate `SpendAuthProof`, `SpendAuthWitness` — **holds `ask`**):
  - Spend secret: `ask: [F; 2]`, paired with the hot prover's fresh `auth_randomizer: [F; 2]` for each spend and vote commitment in `spend_auth_comms`.
- For each output (`NoteV2`):
  - `asset: [F; 2]`, `amount` (64 bits), `d: F`, `pk_d: [F; 2]`, `rseed: [F; 2]`.
- For value balance:
  - `slot_assets: [[F; 2]; n_slots]` — secret assignment of one asset ID per slot.
  - One-hot selector bits assigning each value item to exactly one slot.

### R1CS Statements

#### Owned Note Sub-Circuit (`owned_note`, Hot Prover — Zero `ask`)

Given a viewing-only note witness (`ak`, `nk`, **zero `ask`**) and public
`anchor`:

1. $\mathsf{ivk} = \mathsf{Vision}_4(D_{\text{IVK}},\; \mathsf{ak}_0, \mathsf{ak}_1, \mathsf{nk}_0, \mathsf{nk}_1)$
2. $\mathsf{pk}_d = \mathsf{Vision}_4(D_{\text{PKD}},\; \mathsf{ivk}_0, \mathsf{ivk}_1, d)$
3. $\mathsf{cm} = \mathsf{Vision}_4(D_{\text{CM}},\; \mathsf{asset}_0, \mathsf{asset}_1, \mathsf{amount}, d, \mathsf{pk}_{d,0}, \mathsf{pk}_{d,1}, \mathsf{rseed}_0, \mathsf{rseed}_1)$
4. Enforce $a_j \in \{0, 1\}$ for all 64 bits of $\mathsf{amount}$.
5. Starting from $\text{cur}_0 = \mathsf{cm}$, for each level $\ell = 0, \dots, 31$:
   - Enforce $p_\ell \in \{0, 1\}$.
   - $L_\ell = \text{cur}_\ell + p_\ell \cdot (\text{cur}_\ell + \text{sib}_\ell)$
   - $R_\ell = \text{cur}_\ell + \text{sib}_\ell + L_\ell$
   - $\text{cur}_{\ell+1} = \mathsf{Compress}(L_\ell, R_\ell)$
6. Enforce $\text{cur}_{32} = \mathsf{anchor}$.

#### Spend & Vote Check & Decoupled Cold-Wallet Authorization (`SpendAuthProof`)

For each spend $i$: execute `owned_note` (using only `ak`, `nk`), enforce
$$\mathsf{Vision}_4(D_{\text{NF}},\; \mathsf{nk}_0, \mathsf{nk}_1, \mathsf{cm}_0, \mathsf{cm}_1) = \mathsf{nf}_i$$
and bind `ak` to a blinded public commitment `spend_auth_comms[i]`:
$$\mathsf{Vision}_4(D_{\text{AUTH\_COMM}},\; \mathsf{ak}_0, \mathsf{ak}_1, r_{\text{auth},i,0}, r_{\text{auth},i,1}) = \mathsf{auth\_comm}_i$$

Each non-spending vote $j$ (Governance, LQT, and Syndicate votes) emits
an analogous blinded commitment at `spend_auth_comms[nfs.len() + j]` inside the
same `owned_note` step, so an FVK holder (`ak`, `nk`) cannot forge votes without
`ask`.

A separate cold signer holding `ask` proves `synthesize_spend_auth`
(`STATEMENT = b"penumbra2-spend-auth-v1"`), bound via Ligerito HVZK to
`body.effect_hash()`, demonstrating knowledge of `ask` such that
$\mathsf{ak} = \mathsf{Vision}_4(D_{\text{AK}}, \mathsf{ask})$ matches every
entry in `spend_auth_comms` (spends and votes alike). The hot prover
(`prove_tx_hot_unsigned`) accepts only `&PqFullViewingKey` and never touches
`ask`. Outside R1CS, each **spent** note also carries a per-note 272-byte
BLAKE3 **WOTS+C** one-time signature (`NoteWotsAuth`, verified via
`ligerito_wots::verify_one` against `tx_effect_hash`); unspent voting notes do
not emit WOTS+C signatures so one-time keys are never reused.

#### Multi-Asset Value Balance

Collect all spends (`inflow = true`), outputs (`inflow = false`), and public
external items into `items`. For each item $j$ and slot $s \in \{0, \dots, k-1\}$:

1. Allocate selector bits $\text{sel}_{j,s} \in \{0, 1\}$ and enforce strict
   **prefix-disjoint `enforce_one_hot`** (`tx_circuit.rs:339`). A naive linear
   sum $\sum_{s=0}^{k-1} \text{sel}_{j,s} = 1$ is **unsound in characteristic 2**
   for $k \ge 3$ because $1 + 1 + 1 = 1$, which would let a prover credit one
   input note into three slots simultaneously.
2. Enforce $\text{sel}_{j,s} \cdot (\text{asset}_{j,e} + \text{slot\_asset}_{s,e}) = 0$
   for $e \in \{0, 1\}$ (characteristic-2 equality).
3. Add $\text{sel}_{j,s} \cdot \text{amount}_j$ (zero-extended to `SUM_BITS`)
   into `sums_in[s]` or `sums_out[s]`, enforcing carry-out bit $= 0$.
4. For every slot $s$, enforce bit-for-bit equality `sums_in[s] == sums_out[s]`.

Note that distinct slots may hold the same asset ID only if the prover splits
balanced pairs across them; conservation still holds identically per asset.

## Private Governance & LQT Voting

Each entry in `TxPublic::votes` proves eligibility to vote with weight `power`
in domain `scope` without spending the underlying note, achieving Penumbra v1
`DelegatorVoteProof` parity:

1. Execute `owned_note` against the vote's own public `v.anchor`
   (`snapshot_anchor`, **not** an arbitrary recent pool anchor) and bind
   `owned.ak` to `spend_auth_comms[nfs.len() + i]` for cold-signer
   authorization in `spend_auth_proof`.
2. Enforce bit-for-bit equality between the note's 64-bit `amount` and public
   `power`.
3. Enforce membership of the note's `asset` in the non-empty public set
   `allowed_assets` using prefix-disjoint one-hot selectors
   (`enforce_one_hot`, preventing characteristic-2 odd-parity `[1, 1, 1]`
   forgery when `allowed_assets.len() >= 3`):
   $$\sum_k \text{sel}_k = 1, \qquad \mathsf{asset}_e = \sum_k \text{sel}_k \cdot \text{allowed}_{k,e} \quad (e \in \{0, 1\})$$
4. Enforce equality with the public vote nullifier:
   $$\mathsf{Vision}_4(D_{\text{VOTE}},\; \mathsf{nk}_0, \mathsf{nk}_1, \mathsf{fe}(\mathsf{scope}), \mathsf{cm}_0, \mathsf{cm}_1) = \mathsf{nf\_vote}$$
5. **Unlinkable snapshot non-membership (zero `spend_nullifier` leaked):**
   Compute `spend_nf = Vision4(D_NF, nk, cm)` **privately**, witness an interval
   leaf `(low_val, next_val)` from the depth-32 `IndexedNullifierTree` rooted at
   public `v.snapshot_nf_root`, verify its Vision-4 Merkle inclusion path, and
   enforce strict unsigned 256-bit ordering in-circuit:
   $$\mathsf{low\_val} < \mathsf{spend\_nf} < \mathsf{next\_val}$$
   via 256-bit ripple-carry subtraction (`a + diff + 1 = b`, carry-out $= 0$).

### Consensus Enforcement (`GovProposalRegistry`)

`PqShieldedPool` maintains `GovProposalRegistry` (persisted atomically under
`pq_pool/gov_registry_snapshot`) plus a depth-32 `IndexedNullifierTree`
(`spent_nf_tree`):

- **Voting window:** Verifies the current `block_height` falls within the
  proposal's active `[start_height, end_height]` window.
- **Snapshot binding:** Requires `snapshot_anchor == prop.snapshot_anchor` and
  `snapshot_nf_root == prop.snapshot_nf_root`, blocking post-start
  transfer-and-revote and pre-spent note voting **without** exposing
  `spend_nullifier` on-chain.
- **Eligibility & uniqueness:** Enforces `eligible_asset` match (when
  restricted) and unique `vote_nullifier`.

Because `nf_vote` uses `D_VOTE` and binds `scope`, and `spend_nf` never leaves
the witness, voting never links a note's plaintext voting balance (`power`) to
its eventual spend transaction or links multiple votes cast by the same note.

### Permanent Capital Syndicate Governance (`CompanyProposalVote`)

Share-asset holders vote on Permanent Capital Syndicate proposals via
`ExternalValueFlow::CompanyProposalVote`, which reuses the exact same
`VotePublic` snapshot-anchor + `spend_nullifier` R1CS proof with domain-separated
scope:

```rust
COMPANY_VOTE_SCOPE_BASE = 0x434F_4D50_0000_0000;
scope = COMPANY_VOTE_SCOPE_BASE ^ proposal_id;
```

> **Mainnet Status.** Under `TxApplyPolicy::mainnet()`
> (`allow_experimental_defi_flows: false`), `GovernanceDelegatorVote`,
> `LqtVote`, `CompanyProposalVote`, `StakeUndelegateClaim`, `Margin*`,
> `LoanOffer*`, `Syndicate*`, `DexPosition*`, and `DutchAuction*` remain
> **hard-gated OFF** pending final consensus governance rollout and external
> audit sign-off. The `pq-wasm` wallet exposes `pq_prove_gov_vote`,
> `pq_prove_lqt_vote`, and `pq_prove_company_vote`.
