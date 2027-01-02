# Penumbra v2: End-to-End Architecture

Penumbra v2 is one system, not five. A shielded user, a trader, and an
OpenAI-compatible client enter through the same client surface; consensus
orders and finalizes state; ZODA makes data available; `eddy-v2` keeps
flows private until finality; Syndicate rollups settle proof-carrying
batches; and the compute gateway turns inference into an auditable,
slashable on-chain service. Privacy, settlement, and compute share the
same finality, fee market, and governance caps.

```mermaid
flowchart TB
    subgraph Actors["Actors"]
        USER["Shielded User"]
        TRADER["Trader"]
        OPENAI["OpenAI Client"]
        PCLI["pcli"]
        PQCLI["pcli pq compute gateway"]
    end

    subgraph ConsensusDA["Consensus and DA"]
        SIMPLEX["Simplex BFT"]
        ZODA["ZODA DA"]
        AC52["Accidental Computer #52"]
        FEEMKT["2D Dynamic Fee Market: prove_slots x da_kib"]
        PQGOV["PqGovernanceConfig runtime caps"]
    end

    subgraph Privacy["Privacy: eddy-v2"]
        E1["E1 zoda_dkg over GR(2^64, 8)"]
        E2["E2 additive MLWE q=2^64"]
        E3["E3 eddy_circuit Release128"]
        E4["E4 post-finality FlowDecryptShare"]
    end

    subgraph Rollups["Syndicate ZK Rollups"]
        STITCHES["stitches-rsi"]
        PACER["penumbra-rollup-sdk RollupSettlementPacer"]
        ONACT["OnActivity pacing"]
        FORCE["ForceExit"]
        FALLBACK["permissionless ZK fallback"]
    end

    subgraph Compute["Decentralized Compute"]
        GATEWAY["gateway SSE / routing / EWMA"]
        PROVIDER["pd compute-provider SSE + RAII InFlightGuard"]
        AUDIT["ComputeAuditEngine 20/80 slash split"]
        POOL["RouterPool ERC-4626"]
    end

    USER --> PCLI
    TRADER --> PCLI
    OPENAI --> PQCLI
    PCLI --> SIMPLEX
    PQCLI --> GATEWAY

    SIMPLEX --> ZODA
    ZODA --> AC52
    FEEMKT --> SIMPLEX
    FEEMKT --> ZODA
    PQGOV --> FEEMKT

    E1 --> E2
    E2 --> E3
    E3 --> E4
    E4 --> SIMPLEX
    SIMPLEX --> E1

    STITCHES --> PACER
    PACER --> ONACT
    ONACT --> FORCE
    PACER --> FALLBACK
    FALLBACK --> ZODA

    GATEWAY --> PROVIDER
    PROVIDER --> AUDIT
    AUDIT --> POOL
    GATEWAY --> POOL
```

## 1. Entry: `pcli` and the compute gateway

A **Shielded User** moves and proves value without revealing it to
observers. A **Trader** places orders under the same shielded actions.
An **OpenAI Client** does not need a new mental model: `pcli pq compute
gateway` exposes an OpenAI-compatible interface and routes the request
into the same chain.

The rule is simple: entry points authenticate and format; they do not
settle. Settlement, availability, and decryption all wait for consensus.

## 2. Consensus and data availability

`Simplex BFT` orders actions and decides finality. `ZODA DA` makes the
data behind those actions available to anyone who needs to check,
reconstruct, or decrypt. `Accidental Computer #52` binds ZODA DA encoding and `LigeritoPqBatchV1`
batch verification into one active-leader proof on the critical path
(falling back cleanly to `#49` compact proposals above `max_pq_txs`).

Fees are two-dimensional because the scarce resources are two
different things: `prove_slots` price proving capacity, and `da_kib`
prices data availability. The **2D Dynamic Fee Market: prove_slots x
da_kib** therefore charges each action for the proof it demands and
the bytes it publishes. `PqGovernanceConfig` runtime caps bound this
market at runtime, so parameters can adapt but cannot drift outside
governed limits.

## 3. Privacy: `eddy-v2`

`eddy-v2` is a pipeline, not a single cipher:

1. **E1 `zoda_dkg` over `GR(2^64, 8)`** — distributed key generation
   over a Galois ring, so no single party ever holds a master key.
2. **E2 additive MLWE `q=2^64`** — encrypt additive shares under a
   lattice problem at modulus `q=2^64`.
3. **E3 `eddy_circuit` `Release128`** — prove, in-circuit, that a
   release is correctly formed. The proof is the permission.
4. **E4 post-finality `FlowDecryptShare`** — decryption shares are
   released only after finality, so an unfinalized, reordered, or
   forked action can never leak its flow.

Privacy is thus a finality property: before finality, there is a
ciphertext and a proof; after finality, there is a share.

## 4. Syndicate ZK rollups

`stitches-rsi` composes Syndicate rollup state transitions into
provable batches. The `penumbra-rollup-sdk` `RollupSettlementPacer`
decides when a batch is ready to settle, using `OnActivity` pacing:
settle when there is enough activity to justify a proof, not on a
rigid clock. `ForceExit` lets a user exit without waiting for a
sequencer. If the operator stalls, the **permissionless ZK fallback**
allows anyone to post a valid proof and settle directly.

The invariant is liveness without trust: the operator is fast, but
never necessary.

## 5. Decentralized compute, OpenRouter-style

The `gateway` fronts providers with SSE streaming, routing, and EWMA
latency/quality estimates: route to the provider that is fast and
honest, not merely the cheapest. `pd compute-provider` serves the
same SSE protocol, guarded by an RAII `InFlightGuard` so a crashed or
cancelled request cannot leak capacity or accounting state.

`ComputeAuditEngine` audits completed work and applies a
**20/80 slash split**: 20% compensates the harmed party and 80% burns
or redistributes according to governance, making bad service expensive
and fraud provable rather than anecdotal. `RouterPool` (ERC-4626)
pools stake behind routing, so providers gain capacity only by
posting yield-bearing, slashable stake.

The symmetry with the rest of the chain is deliberate: just as
`eddy-v2` releases shares only after finality, compute pays only
after audit. In both cases, the proof comes first, the value second.

## The one-sentence version

Penumbra v2 finalizes once with `Simplex BFT` and `ZODA DA`, prices
proofs and bytes separately, keeps flows private until finality with
`eddy-v2`, settles rollups permissionlessly with `stitches-rsi`, and
makes inference auditable and slashable through its compute gateway.
