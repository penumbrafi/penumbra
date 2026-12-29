# Penumbra v2 Guide

Welcome to the handbook for **Penumbra v2 (`penumbra-2`)** — covering
**users**, **Syndicate ZK Rollup builders**, and **validators**. Penumbra v2
replaces CometBFT, Ed25519 consensus votes, and Groth16 circuits with Ligerito
HVZK proofs, Vision-4 over $\mathbb{F}_{2^{128}}$, ZODA erasure-coded DA,
`PQ4` mutually authenticated transport, and Simplex-consensus ZK Rollups.

> **Unaudited Engineering Testnet:** `penumbra2-testnet` is an active public
> testnet for user testing, rollup experimentation, operator drills, and
> third-party audit preparation. Do **not** deposit real mainnet value.
> Mainnet activation requires `Qrom128` (`AdmissionPolicy::Release128`),
> independent third-party cryptographic and distributed-systems audit sign-off,
> and multi-operator ceremonies.

## Companion Sites

- **Guide (this site):** [`https://guide.penumbra.fi`](https://guide.penumbra.fi)
- **Protocol Specification:** [`https://protocol.penumbra.fi`](https://protocol.penumbra.fi)
- **Engineering Blog:** [`https://blog.penumbra.fi`](https://blog.penumbra.fi)
- **Testnet Web UI (Veil):** [`https://testnet.penumbra.fi`](https://testnet.penumbra.fi)
- **Live PQ RPC / Status:** [`https://pq.penumbra2.rotko.net/status`](https://pq.penumbra2.rotko.net/status)
- **Source & Releases:** [`https://github.com/penumbrafi/penumbra`](https://github.com/penumbrafi/penumbra/releases)

## How This Guide Is Organized

| Section | Audience | What You'll Do |
|---|---|---|
| [Wallet, Trading, Voting & Margin](./users/wallet_and_trading.md) | Users & Traders | Use Veil, manage `penumbra21...` addresses & `P2K2` memos, vote privately via 12-bit bucketed POST witnesses, trade on the Batch DEX + JIT intents, and open isolated P2P margin vaults |
| [Bridges & Canonical Assets](./users/bridges_and_assets.md) | Users & Solvers | Understand chain-origin asset naming, `InteropTurnstile` caps, Tempo BLS12-381 finality bridging, EVM/BSC QMDB proofs, and 67-of-100 threshold custody |
| [Operating a ZK Rollup & MPP API](./rollups/operating_zk_rollup.md) | Rollup Builders | Compile RV32I ELF32 guests, register `P2RL` ZK rollups, bond share-coin collators, use keyless vaults + `ForceExit`, advance stalled rollups permissionlessly, and accept MPP / HTTP `402` payments |
| [Install `pd` & `pcli`](./testnet/install.md) | Everyone | Download verified portable Linux tarballs (`SHA256SUMS.txt`) or build standalone from source via crates.io |
| [Join as a Validator](./testnet/join_validator.md) | Testnet Validators | Provision hardware, generate Bonsai-160 + Ed25519 KMS keys, configure `PQ4` P2P ports, systemd, and runtime caps |
| [Validator Migration Guide](./migration/mainnet_validators.md) | Mainnet Validators | Execute the continuous-height `penumbra-1 → penumbra-2` upgrade without resetting genesis or breaking IBC v1 |
| [User Turnstile Migration](./migration/users.md) | Holders / Wallets | Migrate legacy `penumbra-1` notes into `penumbra-2` through the rolling turnstile |
| [External KMS & 67-of-100 Custody](./custody/kms_and_threshold.md) | Security Ops | Operate isolated `pd kms-signer`, `pd custody-node`, and keyless `pd custody-coordinator` daemons |
