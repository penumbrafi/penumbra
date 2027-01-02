# Post-Quantum Flow Encryption (`eddy-v2`)

`eddy-v2` brings Penumbra's additively homomorphic threshold flow encryption
([v1 Ideal Functionality](../crypto/flow/ideal.md)) to the post-quantum stack
by splitting responsibilities cleanly across three layers:

- **Epoch Control Plane — ZODA-VSS DKG & Resharing:** dealerless, verifiable,
  robust key generation and epoch rotation over $\mathbb{Z}_q$ (or a Galois
  ring), piggybacked on `EpochAnnounce`.
- **User Data Plane — Threshold Additive-Only MLWE/LWR:** non-interactive
  $O(1)$-size ciphertexts (`~3 KB` per swap pair regardless of validator count
  $n$) using a power-of-two modulus ($q = 2^{64}$ or $2^{128}$) so integer
  arithmetic maps natively onto binary-field Ligerito R1CS (`gadgets::add_bits`).
- **Consensus Plane — Simplex BFT Commit-Order-First:** block $H$ finalizes
  before any partial decryption is emitted, adding **`0 ms`** to
  `nullify_timeout_ms`.

---

## Why Naive ZODA-VSS Does Not Work Directly

1. **Characteristic-2 addition is XOR, not integer addition.** Our existing
   `encode_vss` in `crates/pq/consensus-simplex/src/zoda.rs` operates over
   $\mathbb{F}_{2^{32}}$. Summing shares there computes $v_1 \oplus v_2$
   instead of $v_1 + v_2$. Secret-sharing a symmetric key $K$ (as in
   `market.rs`) gives Shutter-style threshold decryption that reveals every
   *individual* swap after ordering rather than hiding individual sizes behind
   the batch sum.
2. **Per-validator $\mathbb{F}_p$ shares with `ML-KEM-768` do not scale.**
   Encrypting one share to each validator scales as $O(n)$ ciphertext bytes per
   swap (`~109 KB` at $n = 100$) and forces users to prove `ML-KEM-768`
   encapsulation (SHAKE-128 + SHA3-256 + mod-3329 NTT) inside binary-field
   $\mathbb{F}_{2^{128}}$ R1CS.

---

## Architecture in One Picture

```mermaid
flowchart TB
    subgraph C1["1. Epoch Control Plane (once per epoch - ZODA-VSS DKG)"]
        DKG["Each validator i samples short MLWE secret s_i in Z_q^d"]
        VSS["Deal s_i via ZODA-VSS over Z_q / Galois ring (4 blinded check polys)"]
        PK["Sum valid shares -> Committee pubkey PK = (A, b = A*s + e mod q)"]
        SK["Validator j holds threshold share s_j (t-of-n, dealerless reshare on rotation)"]
        DKG --> VSS --> PK
        VSS --> SK
    end

    subgraph C2["2. User Swap (non-interactive, O(1) size for any n)"]
        SW["User swaps delta_1, delta_2 from shielded note"]
        ENC["Encrypt with PK: c1 = r^T*A + e1, c2 = r^T*b + e2 + Delta*v (mod 2^k, ~3 KB)"]
        ZK["Ligerito HVZK tx proof (Release128) binds burned note amount == v + short noise (r, e1, e2)"]
        SW --> ENC --> ZK
    end

    subgraph C3["3. Simplex BFT Finality (Block H - 0 ms decryption overhead)"]
        ORD["ProposeCompact -> Notarize (368 B) -> FinalizeFast (144 B)"]
        LOCK["Block H finalized: exact ordered ciphertexts C_1..C_M are immutable"]
        ORD --> LOCK
    end

    subgraph C4["4. 1-Round Post-Finality Threshold Decryption & DEX Batch Clear"]
        AGG["Every validator sums ciphertexts locally: (C1, C2) = sum_u (c1_u, c2_u)"]
        PART["Val j broadcasts 1-round partial decrypt: w_j = <C1, s_j> + e_smudge + share proof"]
        DEC["Any t valid w_j -> Lagrange interpolate at x=0 -> round -> EXACT batch sum W = sum_u v_u"]
        DEX["DEX SwapExecution clears batch at uniform price (individual v_u hidden forever)"]
        AGG --> PART --> DEC --> DEX
    end

    PK -.->|"public epoch key"| ENC
    ZK -->|"TxGossip"| ORD
    LOCK --> AGG
    SK -.->|"local share"| PART
```

---

## 1-to-1 Mapping onto v1 `FlowEnc` Ideal Functionality

| v1 `FlowEnc` Algorithm | `eddy-v2` Construction | Rounds | Wire Cost |
|---|---|---|---|
| `FlowEnc/DistKeyGen` | Each validator $i$ samples short $s_i \in \mathbb{Z}_q^d$, publishes $pk_i = (A, A s_i + e_i \bmod q)$, and deals $s_i$ via **ZODA-VSS** over $\mathbb{Z}_q$ / Galois ring with 4 blinded check polynomials. Malicious dealers are disqualified cleanly; valid shares sum to $PK$ and $s_j$. Dealerless reshare runs at epoch boundaries alongside `EpochAnnounce`. | Epoch setup (async, off slot path) | Once per epoch per validator |
| `FlowEnc/Encrypt` | Non-interactive additive MLWE encryption under $PK$: $c_1 = r^T A + e_1$, $c_2 = r^T b + e_2 + \Delta v \pmod{2^k}$. Companion Ligerito HVZK proof $\pi_{\text{Enc}}$ (`AdmissionPolicy::Release128`) binds $v$ to the burned swap note via Vision-4 commitment and checks short noise $(r, e_1, e_2)$. | `0` (non-interactive) | `~3 KB` per swap pair ($O(1)$ in $n$) |
| `FlowEnc/Aggregate` | Every validator locally sums all ordered swap ciphertexts for each trading pair in finalized block $H$: $(C_1, C_2) = \sum_{u=1}^{M} (c_{1,u}, c_{2,u}) \pmod{2^k}$. | `0` (local) | `0 B` |
| `FlowEnc/PreDecrypt` | After `FinalizeFast(H)` locks block order, each validator $j$ computes $w_j = \langle C_1, s_j \rangle + e_{\text{smudge}, j} \pmod{2^k}$ with a share-integrity proof and broadcasts one `FlowDecryptShare` message. | `1` (post-finality / pipelined) | One share + proof per validator per active pair |
| `FlowEnc/Decrypt` | Streaming completion as soon as any $t$ (`> 2/3` stake) valid shares arrive: Lagrange-interpolate at $x = 0$ to obtain $\Delta \sum_u v_u + \text{noise}$, then round to the exact integer batch sum $W = \sum_{u=1}^{M} v_u$ and feed `SwapExecution`. | `0` (local) | `0 B` |

---

## Security, Parameters & Adversarial Invariants

| Property | Design & Invariant |
|---|---|
| **Post-quantum security** | 100% PQ assumptions: MLWE + ZODA-VSS + Ligerito HVZK (`AdmissionPolicy::Release128`) + WOTS+C. Zero elliptic curves or pairings. |
| **Modulus & circuit fit** | Power-of-two modulus ($q = 2^{64}$ or $2^{128}$): modular reduction is bit truncation, avoiding expensive prime-modulus emulation inside binary-field $\mathbb{F}_{2^{128}}$ R1CS (`gadgets::add_bits`). |
| **Bandwidth scaling** | Constant $O(1)$ per-swap ciphertext (`~3 KB` per swap pair) from $n = 7$ to $n = 1{,}000+$ validators. |
| **Consensus liveness** | Strictly post-`FinalizeFast` (or 1-block pipelined into $H+1$): decryption adds **`0 ms`** to `nullify_timeout_ms` and cannot trigger view nullifications. |
| **Privacy & smudging** | Noise-smudging term $e_{\text{smudge}, j}$ statistically hides each validator's share $s_j$ by the required flooding margin (sizing $q$, $\Delta$, and $M_{\max}$ so $\sum_u e_{2,u} + \sum_j \lambda_j e_{\text{smudge}, j} < \Delta / 2$). Individual $v_u$ stays hidden unless $\ge t$ stake colludes. |
| **Rogue-key & dealer safety** | ZODA-VSS rejects malformed dealers via the 4 blinded consistency polynomials without restarting the epoch; committee key sums only verified dealers with proof-of-knowledge binding. |
| **DoS & memory safety** | Hard pre-decode byte caps enforced before every `postcard::from_bytes` call on untrusted ciphertexts, DKG deals, and partial decryption shares. Zero panics on malformed inputs. |
| **Safe rollout** | Append-only wire variants on `ReplicatedWireMsg` (preserving `SimplexBlockHeader` v1 wire compatibility with `#![no_std]` `pq-bridge-verifier`). Epoch-gated activation (`activation_epoch: None` by default). |

---

## Penumbra Labs Subagent Swarm Implementation Plan

`eddy-v2` decomposes into **4 scoped implementation tasks** designed to be
executed in parallel/staged order by isolated subagents (after the `#49`–`#52`
compact-DA and block-proof stack lands):

```mermaid
flowchart LR
    E1["Task E1: zoda_dkg.rs (ZODA-VSS DKG & reshare)"]
    E2["Task E2: eddy_v2.rs (MLWE Encrypt / Agg / Decrypt)"]
    E3["Task E3: eddy_circuit.rs + tx_circuit.rs (Ligerito Release128 proof)"]
    E4["Task E4: replicated.rs + simplex_node.rs (Post-finality reveal & DEX)"]
    E1 --> E4
    E2 --> E3
    E2 --> E4
    E3 --> E4
```

| Task | Crate & File Targets | Scope & Invariants | Acceptance Tests |
|---|---|---|---|
| **E1** | `crates/pq/consensus-simplex/src/zoda_dkg.rs` | Generalize ZODA-VSS (4 blinded check polynomials) to $\mathbb{Z}_q$ / Galois ring for dealerless MLWE committee DKG, epoch resharing (same pattern as `quantum_recovery.rs`), and Byzantine dealer disqualification. Reuse `MAX_ZODA_SHARDS` and pre-decode bounds. | Valid $k$-of-$n$ DKG + reshare recovers identical committee secret; forged dealer share rejected without halting epoch; `< k` shares reveal zero secret bits. |
| **E2** | `crates/pq/pq-pool/src/eddy_v2.rs` | Implement additive-only power-of-two MLWE parameters, `encrypt`, `aggregate`, `pre_decrypt` (with noise smudging), `decrypt` (streaming any $t$ valid shares + rounding), share-integrity verification, and hard pre-decode size caps. | Exact recovery of $\sum_{u=1}^{M} v_u$ up to $M_{\max}$; out-of-range noise or tampered share rejected cleanly without panic; ciphertext size constant across $n \in \{7, 32, 100\}$. |
| **E3** | `crates/pq/pq-pool/src/eddy_circuit.rs`, `crates/pq/pq-pool/src/tx_circuit.rs` | Synthesize binary-field R1CS circuit proving ciphertext well-formedness, short noise norm $(r, e_1, e_2)$, and equality of encrypted amount $v$ with the burned swap note via Vision-4 commitment (decoupled companion proof matching `spend_auth_proof`). Verify strictly under `AdmissionPolicy::Release128`. | Honest proof verifies under `Release128`; mutating amount $v$, noise bound, committee key `PK`, or `tx_effect_hash` fails verification; all `cs.public_input(...)` allocated before `cs.witness(...)`. |
| **E4** | `crates/pq/consensus-simplex/src/replicated.rs`, `crates/bin/pd/src/simplex_node.rs` | Append-only `FlowDecryptShare` variant on `ReplicatedWireMsg`, post-`FinalizeFast` 1-round streaming reveal (or 1-block pipelined mode), epoch-gated activation (`activation_epoch: None` default), bounded per-peer rate limiting, and `SwapExecution` batch total handoff. Leave `SimplexBlockHeader` untouched. | 4-node cluster finalizes encrypted swaps with `0 ms` added to `nullify_timeout_ms`, clears exact batch sum after `t` shares, tolerates $f$ offline validators, and rejects spoofed/duplicate shares. |

### Suggested Sequencing

1. Complete and merge `#49`–`#52` (compact shard-only proposals, unified
   `BlockProofStatement`, async Ligerito block prover benchmark, and
   Accidental Computer gate).
2. Launch **E1** and **E2** in parallel in isolated worktrees.
3. Launch **E3** once **E2** fixes the exact MLWE modulus, dimension, and noise
   bounds.
4. Launch **E4** to wire `eddy-v2` behind `activation_epoch: None`, benchmark
   end-to-end swap throughput and reveal latency, and only then schedule
   governance/epoch activation.

---

## QC-Indexed `GR(2^64, 8)` Pre-Weighted Reveal (`n = 21..255`)

Scaling threshold decryption beyond tiny committees (`n > 7`) cannot multiply
scalar smudging noise by integer Lagrange denominators (`O(n!)` growth).
`crates/pq/consensus-simplex/src/eddy_gr64_bridge.rs` eliminates denominator
blowup entirely by piggybacking on the finalized Simplex `FinalizeQC` signer
set `S`:

1. Each signer `j ∈ S` evaluates `λ_j(S) ∈ GR(2^64, 8)` via
   `zoda_dkg::eval_lagrange_at_zero`.
2. Signer `j` multiplies `weighted_j = λ_j(S) · s_j` inside `GR(2^64, 8)`.
3. Signer `j` projects the constant term `u_j = ⟨c1, coeff0(weighted_j)⟩ mod 2^64`.
4. Only **after** projection does signer `j` add scalar smudging noise
   `e_smudge,j ∈ [-B, B]`.

All higher `GR(2^64, 8)` cross-terms cancel on summation, leaving strictly
linear noise `|S| · B < Δ / 2` up to `n = 255` validators (proved in
`fv/PenumbraV2/EddyV2QcBridge.lean`).
