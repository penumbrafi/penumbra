# Bonsai-160 & PQ4 Transport

Validator peer-to-peer links replace X25519-only SecretConnection with a
hybrid post-quantum authenticated transport (`PQ4`, implemented in
`crates/pq/consensus-simplex/src/pq_transport.rs`) using FIPS 203 `ML-KEM-768`,
ephemeral `X25519`, `ChaCha20-Poly1305`, and 160-bit Bonsai hash-based validator
identities.

## Bonsai-160 Validator Identities

Each validator maintains a uniform 160-bit Bonsai WOTS+ identity keypair
(`BonsaiKeyPair` / `BonsaiPublicKey`, `BONSAI_PK_BYTES`) alongside its
consensus `EpochTree`. Validators register epoch trees asynchronously ahead of
expiration so key rollover proceeds without stalling consensus views.

Peer public keys are pinned per validator index in `peer_bonsai_pks`.

## EpochTree & WOTS+C Key Hierarchy

```mermaid
flowchart TB
    SEED["Validator Master Seed"] --> ET["EpochTree (upper_depth)"]
    ET --> SUB["32-View Subtree"]
    SUB --> SLOTS["Per-View WOTS+C Slots (Notarize, Finalize, Nullify)"]
    ET -.->|"Async Rollover"| ANN["EpochAnnounce (Signed Ahead of Expiry)"]
```

## PQ4 Authenticated Handshake

```mermaid
sequenceDiagram
    participant A as Peer A
    participant B as Peer B
    A->>B: ML-KEM-768 Encaps Key + Ephemeral X25519 + Bonsai-160 Sig
    B->>A: ML-KEM-768 Ciphertext + Ephemeral X25519 + Bonsai-160 Sig
    Note over A,B: Verify pinned peer_bonsai_pks + derive ChaCha20-Poly1305 session keys
    A->>B: Exact Bucket-Padded Authenticated Frame
    B->>A: Exact Bucket-Padded Authenticated Frame
```

> **Security Level Note & `PQ5` (`ML-DSA-65`) Upgrade:** A 160-bit Bonsai
> identity digest provides ~`2^80` classical collision resistance and reduced
> quantum multi-target security compared to 256-bit `Vision-4` and `ML-KEM-768`.
> `pq_transport.rs` now implements **`PQ5` (`PQ5S` / `PQ5C`)** using NIST
> FIPS 204 **`ML-DSA-65`** (pure-Rust RustCrypto `ml-dsa`, `1,952 B` pubkey /
> `3,309 B` sig) with the exact same 2-RTT server-authenticates-first flow
> (`connect_client_mldsa65` / `accept_server_mldsa65`, `PQ_FRAME_PAD_BUCKET = 256`)
> to replace Bonsai-160 transport identities cleanly.

## Wire Handshake (`PQ4S` / `PQ4C`, 2-RTT Server-Authenticates-First)

The `PQ4` handshake hides validator indices inside AEAD encryption and requires
the **server to authenticate before the client signs**, preventing an
unauthenticated active MITM from using connecting validators as a deterministic
Bonsai signing oracle:

### Message 1: ServerHello (`PQ4S`, `1,220 B`)

```text
magic("PQ4S", 4 B) || ml_kem_768_ek(1184 B) || server_x25519_pk(32 B)
```

No cleartext validator index is transmitted. The server generates fresh
ephemeral `ML-KEM-768` and `X25519` keypairs for each connection.

### Message 2: ClientFinish (`PQ4C`, `1,124 B`)

```text
magic("PQ4C", 4 B) || ml_kem_768_ct(1088 B) || client_x25519_pk(32 B)
```

No cleartext validator index and **no client Bonsai signature** are sent yet.
Both sides compute the handshake header key:

```text
hdr_aad = BLAKE3("penumbra2-pq-p2p-v4-hdr-aad",
                 server_ek || server_x25519_pk || client_ct || client_x25519_pk)
k_hdr   = BLAKE3("penumbra2-pq-p2p-v4-hdr-key",
                 ss_pq || ss_x25519 || hdr_aad)
```

### Message 3: ServerAuth (`seq = 0`, `aad = hdr_aad`)

```text
enc_len(le32, 4 B) || AEAD_{k_hdr, seq=0}(server_index(le32) || server_bonsai_sig)
```

where `server_bonsai_sig` signs:

```text
BLAKE3("penumbra2-pq-p2p-v4-server-auth",
       hdr_aad || le32(server_index) || server_bonsai_pk)
```

The client checks `enc_len == 4 + BONSAI_SIG_BYTES + 16`, verifies
`server_index == expected_peer_index`, and validates `verify_bonsai` against
`peer_bonsai_pks[server_index]`. If verification fails, the client aborts
immediately **without generating or sending a Bonsai signature**.

### Session Key Derivation

After server authentication succeeds, both parties derive directional stream
keys bound to both static Bonsai public keys and all ephemeral keys:

```text
transcript = BLAKE3("penumbra2-pq-p2p-v3-transcript",
                    "PQ4S" || "PQ4C" || le32(server_index) || le32(client_index) ||
                    server_bonsai_pk || client_bonsai_pk ||
                    server_ek || server_x25519_pk || client_ct || client_x25519_pk)

ikm     = ss_pq || ss_x25519 || transcript
key_c2s = BLAKE3("penumbra2-pq-p2p-v3-c2s", ikm)
key_s2c = BLAKE3("penumbra2-pq-p2p-v3-s2c", ikm)
```

### Message 4: ClientAuth (`seq = 1`, `aad = hdr_aad`)

```text
enc_len(le32, 4 B) || AEAD_{k_hdr, seq=1}(client_index(le32) || client_bonsai_sig)
```

where `client_bonsai_sig` signs:

```text
BLAKE3("penumbra2-pq-p2p-v4-client-auth", transcript)
```

The server rejects unless `enc_len == 4 + BONSAI_SIG_BYTES + 16`,
`client_index < peer_bonsai_pks.len()`, `client_index != my_index`, and
`verify_bonsai` validates against `peer_bonsai_pks[client_index]`.

### Application Framing, Padding & Nonce Discipline

- Application stream frames (`PqAuthWriter` / `PqAuthReader`) use `key_c2s` /
  `key_s2c` with `AAD = transcript`, 12-byte nonce `0x00000000 || le64(seq)`
  starting at `seq = 1`, and fail closed on 64-bit sequence overflow.
- Failed AEAD decryptions do **not** advance `rx_seq`.
- Every frame payload is length-prefixed and zero-padded to the exact minimal
  multiple of `PQ_FRAME_PAD_BUCKET = 256` bytes; receivers reject non-minimal
  padding or non-zero padding bytes.
- Handshakes enforce a strict `10 s` deadline against slowloris probing.

### Legacy Anonymous Transport (`PQ2T` / `PQ2C`)

The unauthenticated `PQ2T` / `PQ2C` handshake is restricted to `#[cfg(test)]`.
Both `pd simplex-start` and `pd pq-node` unconditionally require mutually
Bonsai-authenticated `PQ4`.

## Per-Peer Rate Limiting

Persistent `PQ4` streams enforce a 1-second sliding window `PeerRateLimiter`
bounding both frame count and byte throughput per peer.
