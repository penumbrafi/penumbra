# Penumbra post-quantum roadmap: recoverability first

High-level; each phase below becomes its own design issue. Written 2026-10-02.
Code references are to the `penumbra` repo.
Constraint counts and sizes are estimates, not benchmarks.

## TL;DR

Penumbra cannot become fully post-quantum quickly, and does not need to in
order to protect users. What it needs **now** is *quantum recoverability*:
a pre-deployed, dormant path that lets the rightful owner of a note move it
after elliptic-curve discrete log falls, while an attacker who can solve
discrete log cannot. Everything else (PQ encryption, a PQ pool) is ordered
behind that, except consensus, which recovery depends on and which has the
longest lead time.

Recoverability is the one item that cannot be retrofitted after the break:
if the circuit, verifier and trigger are not already in consensus when it
happens, there is no honest way to ship them afterwards.

## Threat model: assume no warning

We do not try to predict how or when discrete log falls. We assume:

- **No public warning.** A capable attacker has every reason to stay quiet,
  and other chains being attacked first may or may not happen in a way we see.
- **No time to upgrade.** Exploitation can be automated and run against every
  chain in parallel, so there is no window for governance proposals, upgrades,
  or design work after the event.

So whatever we need must be **live and tested beforehand**, with an activation
trigger that still works when elliptic-curve signatures and Groth16 proofs
can no longer be trusted.

## What breaks, and what doesn't

| Component | Today | Quantum impact |
|---|---|---|
| Field (BLS12-377 scalar / decaf377 base), Poseidon377 | hashing | fine (Grover: ~126-bit preimage) |
| Note commitments, nullifiers, SCT | Poseidon377 | fine |
| Key derivation from seed | BLAKE2b, PBKDF2 | fine |
| Proofs | Groth16 / BLS12-377 | **soundness breaks**: a few DLs on the CRS recover the trapdoor, then unlimited forgery. Past proofs leak nothing (perfect ZK) |
| Value commitments + binding sig | Pedersen on decaf377 | **binding breaks** (inflation). Hiding is perfect: old commitments never reveal amounts |
| Spend auth | decaf377-rdsa | **forgery** |
| Note encryption | decaf377 key agreement | **already harvested**: every ciphertext on chain today becomes readable |
| Fuzzy message detection | S-FMD on decaf377 | metadata leak, not funds |
| Governance votes | Groth16 + decaf377-rdsa | **forgeable** |
| Consensus, IBC | ed25519 (CometBFT) | **chain can be forged** |

Privacy leaks through encryption, not through commitments or proofs. And that
leak is retroactive: hybrid encryption (Phase 2) protects new notes only. The
plaintext of every note created before it ships should be considered public
to a future quantum adversary.

## Why recoverability is possible for most wallets today

Seed-derived keys put a hash preimage above every DL-exposed key
(`crates/core/keys/src/keys/spend.rs:69-70`, `fvk.rs:78-95`):

```
mnemonic --PBKDF2-HMAC-SHA512--> seed (32 B)
ask = BLAKE2b(personal="Penumbra_ExpndSd", key=seed, msg=[0]) mod r
nk  = BLAKE2b(personal="Penumbra_ExpndSd", key=seed, msg=[1]) mod q
ak  = ask·B
ivk = Poseidon377(nk, ak)           -> pk_d = ivk·B_d
```

A quantum attacker recovers `ask` from `ak` and `ivk` from `pk_d`, but cannot
invert BLAKE2b to get the seed. So the recovery statement is:

> I know `seed` such that `ask, nk = BLAKE2b-expand(seed)`, `ak = ask·B`,
> the note opens to the address derived from `(ak, nk)`, it is in the SCT at
> the frozen anchor, its nullifier is unspent, **and this proof is bound to
> the recovery transaction's outputs** (tx hash as a public input).

The last clause is not optional. After the break the proof is the only
authorization left, since signatures are forgeable. A proof that does not
commit to its destination can be copied out of the mempool and redirected.

The address-integrity part already exists in the spend circuit
(`shielded-pool/src/spend/proof.rs:206-209`). Recovery adds the BLAKE2b
expansion and `ak = ask·B` in front of it. Cost: BLAKE2b is 64-bit ARX and
must be bit-decomposed in a prime-field circuit; a keyed hash is two
compressions, so four in total, roughly 150–250k constraints. `ask` needs no
in-circuit reduction mod r: multiply `B` by the 512-bit output directly,
since `B` has order r. Acceptable for a one-off proof. Proving from the
mnemonic (2048 rounds of PBKDF2) is not; the proof starts from the seed bytes.

## Gaps that must be closed before the break

1. **Threshold custody is not recoverable.** DKG produces `ask` as shares,
   and `nk` as the sum of every participant's committed-then-revealed random
   contribution (`crates/custody/src/threshold/dkg.rs:322-336`; the
   trusted-dealer path draws it at random, `config.rs:191`). There is no
   seed. The only non-DL secret is `nk`, which every participant and every
   FVK holder (hot prover, view server, auditor) knows, so "prove knowledge
   of `nk`" would let viewers steal. Needs a new derivation for new threshold
   addresses (e.g. `nk` bound to a hash of a signer-only secret) **before
   more value sits in them**. Zcash has the same gap for FROST-controlled
   Orchard addresses under its draft quantum-recoverability ZIP
   (<https://zips.z.cash/draft-ecc-quantum-recoverability>).
2. **Keys stored without a seed** (imported `ask`/`nk`, exported spend keys)
   cannot recover. Wallets should keep and back up the seed, and docs
   should say so now.
3. **No PQ proof system in consensus.** The recovery proof must be verified
   by something whose soundness survives the break: a hash-based ZK SNARK.
4. **Silent inflation before anyone notices, and the anchor problem.** Groth16
   forgery needs only a few discrete-log computations on the CRS. After that the
   attacker cannot spend other people's notes (they lack `nk`), but can mint
   value and drain IBC escrows, and shielded amounts hide it. So the pool at
   any anchor chosen *after* the break may already hold counterfeit notes,
   and those recover like any other. Choosing the anchor is the central
   problem, not a detail. Damage limitation: extend the existing value circuit
   breakers (`crates/core/component/dex/src/component/circuit_breaker`) to
   bound what an undetected forger can extract, e.g. per-asset IBC outflow
   limits.
5. **No trigger that survives the break.** After the break, Groth16 spends
   must be rejected. Who flips it has to be decided in advance, and most
   obvious options fail:
   - governance votes are themselves Groth16 + decaf377 signatures, so a
     post-break vote is forgeable;
   - a canary (a DL-bounty key whose sweep fires the freeze) only catches an
     attacker who chooses to sweep it;
   - a verifier that sits disabled in consensus is code no one has run.
6. **Consensus itself.** If validator ed25519 keys can be forged, the freeze
   can be forged too. Recovery is only meaningful on a chain whose finality
   survives.

## Roadmap (ordered)

Phases 0 and 1 are the recoverability deliverable. Phase 3 (consensus) has
the longest lead time, since it goes through CometBFT upstream, and should
start in parallel with them.

### Phase 0 — recoverability groundwork (start now; mostly spec, cheap)
- Specify the recovery statement above, including destination binding,
  frozen-anchor and nullifier-set semantics.
- Fix the threshold-custody derivation for new addresses (gap 1).
- Wallet guidance and UX: keep the seed, warn on seedless imports (gap 2).
- Test vectors: seed → (ask, nk, ivk, addresses) across pcli, Prax, Ledger.
- Decide the trigger and anchor policy (gaps 4, 5), including supply and IBC
  outflow limits.

### Phase 1 — dormant PQ verifier + recovery circuit in consensus
- Proof system: Spartan (R1CS, so existing arkworks gadgets carry over) +
  a hash-based multilinear commitment such as WHIR, over the **same**
  BLS12-377 scalar field.
  The field has 2-adicity 47, good for FFT/FRI-style codes, and needs no
  extension field. decaf377 arithmetic stays native, which is what makes
  `ak = ask·B` cheap in the recovery circuit.
- Security: the BCS / Fiat-Shamir transform for these IOPs is proven
  post-quantum in the QROM (Chiesa–Manohar–Spooner 2019), but concrete
  security is lower than classical. Parameters must target the QROM bound,
  not "100-bit classical".
- Zero-knowledge: recovery must not reveal which note. ZK for Spartan over a
  hash-based multilinear commitment (masked sumcheck, randomized codewords)
  is less mature than for Groth16 and needs a specified, reviewed
  construction.
- Ship the recovery verifier **disabled**, with the trigger from Phase 0,
  which also disables Groth16 spends. Run regular testnet drills that
  actually fire it.

### Phase 2 — stop the leak going forward
- Hybrid note encryption: **ARC377**, ML-KEM-768 + decaf377 with an
  X-Wing-like combiner. X-Wing is defined and proven for X25519; a decaf377
  instantiation needs its own combiner and security analysis.
- Open problem: ML-KEM has no equivalent of `pk_d = ivk·B_d`, so unlinkable
  diversified addresses and address size (~1.2 KB public keys) need a design.
- Protects new notes only (see "What breaks").

### Phase 3 — consensus and IBC survive (start in parallel with 0–1)
- Hybrid validator signatures (ed25519 + ML-DSA) in CometBFT. Cost: ML-DSA-44
  signatures are ~2.4 KB, so ~240 KB per commit at 100 validators, which light
  clients will feel.
- IBC light clients that verify the hybrid signatures.

### Phase 4 — a fully PQ shielded pool (v2)
- One PQ proof per transaction; balance checked in-circuit (drop Pedersen
  value commitments and the binding signature; tx hash as public input).
- Spend auth, keeping custody separate from proving. Options:
  - a hash-based signature (Poseidon XMSS/WOTS) verified in-circuit, with the
    key root committed in the address. Stateful: restoring from seed or using
    two devices leads to one-time key reuse and forgery; NIST SP 800-208
    restricts stateful schemes to tightly controlled environments. This is
    the main risk of this option, not a detail;
  - ML-DSA verified in-circuit: stateless, but its arithmetic is non-native
    to the 377 field;
  - the custody device proves knowledge of the spend secret itself: simplest,
    but heavy for hardware wallets.
  PQ threshold signing is an open problem.
- PQ detection (replace S-FMD), or PIR-based scanning.
- Voluntary migration into v2 before Q-day, so recovery becomes the fallback
  instead of the plan.

## Non-goals for this issue

- Choosing concrete parameters (proof sizes, rates, query counts).
- PQ DEX / flow-encryption design.

## Open questions

- Trigger design (gap 5): which mechanism survives the break, and how to stop
  a false trigger from freezing the chain.
- Anchor choice (gap 4): the break time is unknown, so any anchor is either
  too early (honest notes lost) or possibly too late (counterfeits recovered).
- What to do with notes whose owners don't recover (expiry, or leave frozen
  forever).
- Whether recovery outputs land in a v2 pool (needs Phase 4) or a
  transparent holding state, which would give up privacy for recovered funds.
