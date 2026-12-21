# Chapel (BSC testnet, chain id 97) fixtures for the `xx-bnbchain` client tests

Copied unmodified from the brinance repo `vectors/bsc/chapel/` (owner: Agent 5, recorded by
`integration/tools/fetch_bsc.py`; provenance inside each file):

- `epoch_143480000.json`, `epoch_143481000.json`: epoch blocks E1, E2 with E-5..E+100 and the previous epoch header.
- `target_143481200.json`: target T = 143481200 and descendants.
- `getproof_wbnb_143481838.json`: `eth_getProof` for WBNB `0xae13…a7cd` `balanceOf` slots at block 143481838.
- `params.json`: Chapel parameters.

New in this fork (Agent 2, 2026-11-19, read-only `eth_getBlockByNumber` against
`bsc-testnet-rpc.publicnode.com`; provenance inside the file; to be added to `/vectors` by Agent 5):

- `headers_143481838_143488004.json`: 143481838..143481842 (finality segment for the getproof
  block, whose hash and stateRoot equal the getproof vector's header) and E..E+4 for the seven
  epoch blocks 143482000..143488000.

Every header is checked in the tests: keccak256(RLP rebuilt from the JSON) == the RPC `hash`.
`SHA256SUMS` pins the files.
