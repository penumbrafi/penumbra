# The `eddy` construction

The v1 classical `eddy` construction (threshold Decaf377 ElGamal over
`FlowEnc`) was never activated on mainnet and is superseded in Penumbra v2 by
[`eddy-v2` (Post-Quantum Flow Encryption)](../../v2/eddy_v2.md).

`eddy-v2` keeps the exact same [Ideal Functionality](./ideal.md) interface
(`DistKeyGen`, `Encrypt`, `Aggregate`, `PreDecrypt`, `Decrypt`) using:

- **ZODA-VSS** over $\mathbb{Z}_q$ / a Galois ring for dealerless epoch DKG
  and validator-set resharing;
- **Threshold additive-only MLWE/LWR** with a power-of-two modulus for $O(1)$
  non-interactive user ciphertexts and Ligerito HVZK (`Release128`) proofs;
- **Post-`FinalizeFast` 1-round reveal** in Simplex BFT so flow decryption
  adds `0 ms` to `nullify_timeout_ms`.
