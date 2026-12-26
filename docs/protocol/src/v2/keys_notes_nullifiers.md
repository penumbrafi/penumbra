# Keys, Notes, Memos & Nullifiers

## Domain Separators

Every algebraic hash in the Penumbra v2 shielded pool passes a distinct 128-bit
domain tag in state lane `s[2]` of `Vision-4` `hash_elems`:

| Constant | Hex Value | Purpose |
|---|---|---|
| `D_ASK` | `0x7032_6173_6b00_0000_0000_0000_0000_0001` | Spend authorization key derivation |
| `D_NK` | `0x7032_6e6b_0000_0000_0000_0000_0000_0002` | Nullifier key derivation |
| `D_AK` | `0x7032_616b_0000_0000_0000_0000_0000_0003` | Authorization verification key `ak` |
| `D_IVK` | `0x7032_6976_6b00_0000_0000_0000_0000_0004` | Incoming viewing key `ivk` |
| `D_PKD` | `0x7032_706b_6400_0000_0000_0000_0000_0005` | Diversified transmission key `pk_d` |
| `D_CM` | `0x7032_636d_0000_0000_0000_0000_0000_0006` | Note commitment `cm` |
| `D_NF` | `0x7032_6e66_0000_0000_0000_0000_0000_0007` | Spend nullifier `nf` |
| `D_EMPTY` | `0x7032_656d_7074_7900_0000_0000_0000_0008` | Empty leaf hash in commitment tree |
| `D_VOTE` | `0x7032_766f_7465_0000_0000_0000_0000_0009` | Scoped governance/LQT vote nullifier |

The leading ASCII bytes encode `"p2"` followed by the tag name (`ask`, `nk`,
`ak`, `ivk`, `pkd`, `cm`, `nf`, `empty`, `vote`) and a unique trailing byte.

## Key Hierarchy & Diversified Addresses

From secret spending material `ask` $\in \mathbb{F}_{2^{128}}^2$ and `nk`
$\in \mathbb{F}_{2^{128}}^2$:

$$\begin{aligned}
\mathsf{ak} &= \mathsf{Vision}_4(D_{\text{AK}},\; \mathsf{ask}) \\
\mathsf{ivk} &= \mathsf{Vision}_4(D_{\text{IVK}},\; \mathsf{ak} \parallel \mathsf{nk}) \\
\mathsf{pk}_d &= \mathsf{Vision}_4(D_{\text{PKD}},\; \mathsf{ivk} \parallel d)
\end{aligned}$$

### Why `pk_d` is 256 Bits

`pk_d` occupies two field elements ($\mathbb{F}_{2^{128}}^2$, 32 bytes) rather
than one. If `pk_d` were 128 bits, a birthday attack of work $\sim 2^{64}$ could
find two distinct viewing keys mapping to the same `pk_d`, yielding two distinct
nullifiers for a single note commitment and breaking double-spend soundness.

### Address Wire Format

A Penumbra v2 payment address encodes **48 raw bytes**:

```text
address (48 B) = diversifier (16 B) || pk_d (32 B)
```

Decoders MUST reject addresses whose 32-byte `pk_d` is all zeros. Addresses are
encoded for users via BIP-350 Bech32m with HRP `penumbra2` (`penumbra21...`),
or as canonical lowercase hex with prefix `penumbra2_` (96 hex characters).

## Notes & Commitments

A note consists of `(asset, amount, d, pk_d, rseed)` where `asset`, `pk_d`, and
`rseed` are 256-bit digests (`[F; 2]`), `d` is a 128-bit diversifier (`F`), and
`amount` is a 64-bit unsigned integer embedded as a field element.

Its commitment is:

$$\mathsf{cm} = \mathsf{Vision}_4(D_{\text{CM}},\; \mathsf{asset}_0, \mathsf{asset}_1, \mathsf{fe}(\mathsf{amount}), d, \mathsf{pk}_{d,0}, \mathsf{pk}_{d,1}, \mathsf{rseed}_0, \mathsf{rseed}_1)$$

Empty leaves in the commitment tree evaluate to the domain-separated empty leaf
digest under `D_EMPTY`.

## Commitment Tree & Anchor Window

Note commitments are appended to a binary Merkle tree of fixed depth
`TREE_DEPTH = 24` using Vision-4 2-to-1 MMO compression.

To allow concurrent transaction proving without unbounded memory growth,
consensus maintains a bounded FIFO sliding window `anchor_history` of at most
`MAX_VALID_ANCHORS = 256` recent roots (mirrored by `valid_anchors`). Spends
and votes referencing any root outside this window are rejected.

## Nullifiers & Tachyon Accumulator

A spend nullifier is:

$$\mathsf{nf} = \mathsf{Vision}_4(D_{\text{NF}},\; \mathsf{nk}_0, \mathsf{nk}_1, \mathsf{cm}_0, \mathsf{cm}_1)$$

### Epoch Accumulator Chain

`TachyonNullifierAccumulator` tracks nullifiers per epoch and folds closed
epochs into a rolling 32-byte root:

1. Genesis:
   $$\text{root}_0 = \mathsf{BLAKE3}(\text{"penumbra2-nf-genesis"},\; \emptyset)$$
2. On `seal_and_prune_epoch()` for epoch $e$:
   - Sort all nullifiers spent during epoch $e$.
   - Compute the Merkle root $\text{epoch\_root}_e$ (using domain tag
     `"penumbra2-nf-epoch-empty"` if the epoch had no spends).
   - Advance the historical chain root:
     $$\text{root}_{e+1} = \mathsf{BLAKE3}(\text{"penumbra2-nf-anchor-chain"},\; \text{root}_e \parallel \mathrm{le64}(e) \parallel \text{epoch\_root}_e)$$
   - Clear the accumulator's active set and return the sorted nullifiers for
     ZODA DA archival.

### Current Double-Spend Enforcement

> **Invariant.** `TachyonNullifierAccumulator` compacts epoch roots for
> archival and future recursive non-membership proofs, **but the pool does not
> yet prune `spent_canonical_nullifiers: BTreeSet<Nullifier>` on epoch rollover.**

Every spend is checked against the complete, permanent
`spent_canonical_nullifiers` set. Cross-epoch double-spends are therefore
rejected unconditionally without relying on unimplemented cross-epoch
non-membership proofs.

## Fee-Tiered Encrypted DA Memos

Encrypted memos ride in the ZODA DA payload rather than validator consensus
state and are padded into fixed-size buckets so message length never leaks:

| Tier | Bucket Size | Max Plaintext | Extra DA Fee |
|---|---:|---:|---:|
| `DaMemoTier::None` | `0 B` | `0 B` | `0 uUM` |
| `DaMemoTier::Standard512` | `512 B` | `510 B` | `500 uUM` |
| `DaMemoTier::Extended2048` | `2048 B` | `2046 B` | `2000 uUM` |

Each non-empty `PqEncryptedMemo` contains `(tier, nonce[24], ciphertext, tag[32])`
and uses Encrypt-then-MAC over BLAKE3 (256-bit symmetric post-quantum security):

1. Subkey derivation:
   - $K_{\text{enc}} = \mathsf{BLAKE3}(\text{"penumbra2-pq-memo-kenc-v1"},\; K)$
   - $K_{\text{mac}} = \mathsf{BLAKE3}(\text{"penumbra2-pq-memo-kmac-v1"},\; K)$
2. Plaintext framing: 2-byte little-endian length prefix followed by plaintext
   and zero padding to the tier bucket length (`512` or `2048` bytes).
3. Keystream XOR (counter index $i = 0, 1, \dots$ for 32-byte blocks):
   $$\text{ks}_i = \mathsf{BLAKE3}(\text{"penumbra2-pq-memo-ks-v1"},\; K_{\text{enc}} \parallel \text{nonce} \parallel \mathrm{le64}(i))$$
4. Authentication tag bound to `aad` (e.g. `tx_effect_hash`):
   $$\text{tag} = \mathsf{BLAKE3}(\text{"penumbra2-pq-memo-mac-v1"},\; K_{\text{mac}} \parallel \text{nonce} \parallel \mathrm{le32}(\text{bucket\_bytes}) \parallel \mathrm{le32}(|\text{aad}|) \parallel \text{aad} \parallel \text{ciphertext})$$
5. Decryption checks bucket size, recomputes `tag`, compares tags in constant
   time (`ct_eq_32`), and only then decrypts and validates the length header.

### Third-Party Post-Quantum Memo Encryption (FIPS 203 ML-KEM-768)

Penumbra v2 supports third-party recipient encrypted memos using pure-Rust
FIPS 203 **ML-KEM-768** (`ml-kem 0.3.2`, `no_std` + `alloc` + `zeroize`,
verified on `wasm32-unknown-unknown`) wrapped in a `PqKemEncryptedMemo` envelope:

- **Wire magic:** `MLKEM768_ENVELOPE_MAGIC = b"P2KM"` (4-byte prefix allowing
  unambiguous detection alongside legacy symmetric memos in
  `pq_try_decrypt_note_memo`).
- **Deterministic viewing-key derivation:** A wallet's `PqFullViewingKey` (and
  `PqSpendKey`) derives a 64-byte ML-KEM-768 decapsulation seed (`d || z`)
  deterministically from `ivk`:
  $$d = \mathsf{BLAKE3}(\text{"penumbra2-mlkem768-d-v1"},\; \mathsf{ivk}), \qquad z = \mathsf{BLAKE3}(\text{"penumbra2-mlkem768-z-v1"},\; \mathsf{ivk})$$
  and exposes the resulting **1,184-byte** public encapsulation key via
  `memo_encapsulation_key()` / `pq_derive_memo_ek` without exposing `ask`.
- **Encapsulation & AAD binding (`encrypt_to_ek`):** The sender samples 32
  bytes of randomness from `OsRng`, runs `ek.encapsulate_deterministic(&m)` to
  produce `(ct[1088], ss)`, derives the symmetric memo key
  $$K = \mathsf{BLAKE3}(\text{"penumbra2-mlkem768-memo-key-v1"},\; ss \parallel ct),$$
  and encrypts the fixed-bucket `PqEncryptedMemo` with AAD bound to
  `aad || ct`. Temporary seed and key buffers are volatile-zeroed after use.
- **Decapsulation (`decrypt_with_ivk`):** The recipient checks
  `|ct| == 1088`, re-derives the decapsulation key from `ivk`, recovers `ss` and
  `K`, verifies `tag` over `aad || ct` in constant time, and decrypts.
- **Backward compatibility:** `memo::encrypt_with_nonce` remains restricted to
  `pub(crate)`. `pq-wasm` exports `pq_derive_memo_ek`,
  `pq_encrypt_note_memo_mlkem768`, and `pq_prove_multi_send_mlkem`;
  `pq_try_decrypt_note_memo` attempts `P2KM` ML-KEM-768 decapsulation first and
  falls back to legacy symmetric decryption under `sk.ivk()` for older self-send
  memos.
