# Chapel Eureka v3.0.2 packet seq 2 (real BSC testnet data)

Copied unmodified from the brinance repo `vectors/bsc/chapel/eureka-seq2/` (recorded 2026-11-25
by its `fetch.py`, read-only RPC `bsc-testnet.publicnode.com`; provenance inside each file; full
description in that README):

- `headers.json`: Parlia headers to create a BNB client at 144766995 and update it across the epoch
  blocks 144767000..144771000 to 144771635.
- `getproof.json`: `eth_getProof` of the ICS26Router proxy `0x38A4…4771` for the packet commitment
  slot of `client-0` seq 2 at 144771635.
- `packet.json`: the `SendPacket` receipt (tx `0x3e47…3464`, block 144767382) and the decoded packet.

`SHA256SUMS` pins the files. ../eureka_v3.0.2/router_storage_proofs.json is the anvil vector
(brinance `vectors/eureka-v3.0.2/`, no Parlia).
