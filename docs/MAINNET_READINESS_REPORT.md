# Penumbra 2 (`penumbra-2`) — Mainnet Readiness Report

**Date:** 2026-12-26  
**Backend / Contracts Repo:** `/steam/rotko/penumbra` (branch `feat/permissionless-simplex-join`)  
**Frontend Repo:** `/steam/rotko/penumbra-web` (branch `feat/penumbra2-testnet`)  
**Live Testnet:** `https://testnet.penumbra.fi` | RPC `https://pq.penumbra2.rotko.net` (CT 1120 on `bkk07`)  
**Verdict:** **Engineering & multi-host chaos verification COMPLETE** — all automated gates, PolkaVM V2 trustless settlement, 4-host physical `PENUMBRA_MAINNET_MODE=1` soak/chaos/triple-epoch-rollover drill, live CT 1120 upgrade continuity, and cross-chain supply/security invariants **PASSED**. Real-value mainnet launch still requires the **external sign-off gates** listed in Section 7.

---

## 1. Phase 1 — Mainnet-Grade PolkaVM V2 Verifier (Live on Polkadot Hub Paseo)

Upgraded from monolithic `processed_packets` storage to **O(1) per-packet storage** (`blake3("penumbra2-pvm-pkt-v1", packet_id)`) plus pure `#![no_std]` **chunked multi-tx verification** (`VoteChunk`, `PendingHeaderAcc`, `QmdbPacketArgs`, selectors `0x05` accumulate, `0x06` settle/mint, `0x07` rotate epoch) preserving `0x01`–`0x04` wire compatibility.

- **Contract Address (Paseo):** `0x67ce24f1a7b6fbfaa457860745f3067b4f732b42`
- **Artifact:** ReviveV1 `.polkavm` (`105,227 B`, `opt-level = 3`, magic `PVM\0\0`)
- **Deploy Tx:** `0x9f0f18451f964b866f09301a654380992e97cea65d8d669b2ecaf3fbd2ce711a` (`gasUsed = 2,626,276`, initialized at live `simplex_epoch = 4`, 7 validators)
- **Minter Handoff (`wUM.setMinter(V2)`):** `0xdfde3bca74b6e2feb99a5fcb647a0e18de6c92e1017780db39eeb8221ef48841` (`gasUsed = 1,324`)
- **Live Automated Burn Settlement (`seq = 4`, `1.000000 UM`, height `430530`, view `2482`):** `0x68086845f705dce00345a2186c0950eade2805bf52cbebd57cfaa6e4da0ebe86` (`processed = 1`, `executedMints(4) = True`)
- **Gas Benchmarks (Live Paseo):**
  - Single-tx `0x01` verify (`4,215 B`): `est_gas = 61,337`
  - Chunked `0x05` (2 votes → `finalized=False`): `est_gas = 25,051`
  - Chunked `0x05` (5 votes → `finalized=True`): `est_gas = 54,735`
- **Unit Verification:** `penumbra-pq-bridge-contract` **3/3 passed** (including 21-validator chunked `5+5+5` quorum, duplicate rejection, premature settle rejection, and chunked epoch rotation).

Source files:
- [`crates/pq/pq-bridge-contract/src/lib.rs`](file:///steam/rotko/penumbra/crates/pq/pq-bridge-contract/src/lib.rs)
- [`crates/pq/pq-bridge-contract/tests/vault_settlement.rs`](file:///steam/rotko/penumbra/crates/pq/pq-bridge-contract/tests/vault_settlement.rs)
- [`crates/pq/pq-bridge-polkavm/src/main.rs`](file:///steam/rotko/penumbra/crates/pq/pq-bridge-polkavm/src/main.rs)
- [`contracts/build/polkavm-verifier-paseo.json`](file:///steam/rotko/penumbra/contracts/build/polkavm-verifier-paseo.json)

---

## 2. Phase 2 — Consensus-Driven Outbound Bridge & Replicated P2P Proofs

- Extended `ReplicatedFinalizedBlock` in [`replicated.rs`](file:///steam/rotko/penumbra/crates/pq/consensus-simplex/src/replicated.rs) with `header`, `notarize_votes`, `finalize_votes`, `active_identities`, and `next_epoch_identities`.
- Added deterministic `emit_consensus_ibcv2_packets` in [`simplex_node.rs`](file:///steam/rotko/penumbra/crates/bin/pd/src/simplex_node.rs) to emit outbound `ibcv2/packets/{chain_id}/{seq}` QMDB entries inside block execution with zero HTTP trigger in `mainnet_mode`.
- Wired replicated P2P QMDB commit, `ArchivedBlockDto` archiving, and `epoch_rotation_proofs` export.
- Verified by unit test `consensus_ibcv2_burn_emits_qmdb_packet_idempotently` in `pd --lib`.

---

## 3. Phase 3 — Release Test Suites, Fuzzing, Dual Builds & Frontend Verification

| Suite / Artifact | Result |
|---|---|
| `penumbra-pq-bridge-verifier` | **PASS** |
| `penumbra-pq-bridge-contract` | **3/3 passed** |
| `penumbra-pq-pool --lib` | **51/51 passed** (1 ignored bench) |
| `penumbra-consensus-simplex --lib` | **79/79 passed** (includes `test_4_node_kill_one_while_one_lags_recovers_without_deadlock`) |
| `pd --lib` | **46/46 passed** (includes `test_3_of_4_kms_quorum_succeeds_with_one_unreachable_endpoint` & `consensus_ibcv2_burn_emits_qmdb_packet_idempotently`) |
| Adversarial fuzz (`prop-fuzz`, 300,000 inputs) | `pq_tx_verify` 100k / 0 crashes; `qmdb_proof` 100k / 0 accepted / 0 crashes; `bridge_contract` (incl. `VoteChunk`) 100k / 0 crashes |
| Hardened binary (`/tmp/pd-mainnet-hardened`, CT 977) | `111M` (`--no-default-features --features download-proving-keys`, zero `devnet-experimental`) |
| Testnet binary (`target/release/pd`, CT 977) | `113M` (default features) |
| Veil frontend (`apps/veil`) | `tsc --noEmit` OK, Vitest **44/44 files (301 passed)** incl. OBV & `chainBlockCandleOpens`, `next build` **38/38 pages**, deployed live to `https://testnet.penumbra.fi` |

---

## 4. Phase 4 — 4-Host Physical `PENUMBRA_MAINNET_MODE=1` Soak, Chaos & Epoch-Rollover Drill

Executed across **4 distinct physical Rotko servers** on internal DC fabric (`160.22.180.x`, zero external transit, temporary source-scoped `nftables` rules removed cleanly afterward):
- `val-0`: `bkk06` (`160.22.180.6`)
- `val-1`: `bkk07` (`160.22.180.7`)
- `val-2`: `bkk08` (`160.22.180.8`)
- `val-3`: `bkk11` (`160.22.180.11`)

Configuration: isolated per-host `pq-keygen --epoch-upper-depth 1` + `kms-keygen`, 4 remote `pd kms-signer` daemons (`:36660`), 4 `PENUMBRA_MAINNET_MODE=1 pd simplex-start` nodes (`slot_ms=1500`, `nullify_timeout_ms=1200`, `zoda_k=2`, `views_per_epoch=64`).

### Real Mainnet Bugs Found & Fixed During Chaos Testing
1. **Simplex BFT 1-lagging + 1-killed permanent deadlock** ([`replicated.rs`](file:///steam/rotko/penumbra/crates/pq/consensus-simplex/src/replicated.rs)): When `val-0` and `val-1` already signed `Nullify(v)` while `val-2` caught up and `val-3` died, `val-2` could receive rebroadcast `Propose(v)`/`Notarize(v)` and sign `Finalize(v)`, creating an irrecoverable 2-Nullify vs 1-Finalize deadlock. Fixed with:
   - `RelayNotarizedProposal` (QC-backed proposal relay)
   - `> f` Finalize guard on `cast_nullify`
   - Symmetric `observed_nullify_power > f` abandonment guards in `handle_propose`, `RelayNotarizedProposal`, `try_advance_view`, `poll_pending_commit`, and `drain_sync_queue`
   - Stopping `Propose`/`Notarize`/`Finalize` rebroadcast once `self.nullified_views` contains `view`
   - Immediate `f + 1` timeout amplification in `handle_nullify` and 1-view lag `SyncRequest` trigger
   - Locked in by regression test `replicated::tests::test_4_node_kill_one_while_one_lags_recovers_without_deadlock`.
2. **All-or-nothing remote KMS signing halted `07-tendermint` commits on 1-of-4 KMS crash** ([`simplex_ibc.rs`](file:///steam/rotko/penumbra/crates/bin/pd/src/simplex_ibc.rs)): Updated `PreparedFinalizedBlock` + `sign_prepared_block` to record `CommitSig::BlockIdFlagAbsent` for unreachable KMS endpoints and accept `> 2/3` voting power quorum (`connect_timeout=600ms`, `timeout=2s`). Locked in by `test_3_of_4_kms_quorum_succeeds_with_one_unreachable_endpoint`.
3. **`BlockSync` rejected restarted validators after `SIGKILL`** ([`simplex_node.rs`](file:///steam/rotko/penumbra/crates/bin/pd/src/simplex_node.rs#L11576-L11585)): On restart at `current_height > 0`, `ReplicatedP2pConfig.initial_app_hash` was initialized with Cnidarium JMT (`last_app_hash`) instead of `evm_qmdb.root()`, causing `verify_archived_block` to reject `blk_{h+1}`. Fixed by loading `evm_qmdb.root()` when `current_height > 0 && active_keys() > 0`.
4. **Empty `post_app_hash_hex` on replicated `/consensus/blocks`** ([`simplex_node.rs`](file:///steam/rotko/penumbra/crates/bin/pd/src/simplex_node.rs)): Populated from archived blocks with fallback to next block's `app_state_root`.
5. **Axum extractor ordering leaked HTTP `422` before auth check on `admin_router`** ([`simplex_node.rs`](file:///steam/rotko/penumbra/crates/bin/pd/src/simplex_node.rs)): Added `require_privileged_middleware` running before `Json<T>` extraction so unauthenticated proxied admin POSTs fail closed with HTTP `403`.
6. **Display fix for `/consensus/bridge-status` `simplex_epoch` in replicated mode** ([`simplex_node.rs`](file:///steam/rotko/penumbra/crates/bin/pd/src/simplex_node.rs#L3645-L3651)): Read `replicated_handle.current_epoch()` instead of hardcoded `g.view / 512`. (Applied locally after the CT 1120 binary was deployed; CT 1120 single-host uses `g.view / 512` which matches its live `simplex_epoch=8`.)

### Verified 4-Host Drill Results (Final Run)
- **`[0/6]`–`[2/6]` Mesh & Boot:** 4/4 isolated PQ+KMS nodes online over scoped `nftables` rules (`36656`, `36660`).
- **`[3/6]` Security Lockdown:** All 7 privileged/experimental routes returned HTTP `404` on public `:36657`; unauthenticated proxied admin POSTs returned HTTP `403` (`/sign_withdrawal=403`, `/bridge/eth/bootstrap=403`); valid Ligerito `FrostBridgeMint` (`91,240 B`, `32.2 ms` prove) rejected on public `/submit_tx`.
- **`[4/6]` Quorum Finality & Parity:** All 4 hosts reached height ≥ 8 with bit-exact 64-hex `app_hash` parity at height 8 (`93bd8d8868b8817e859d304fbd0b8bc9a2f5c433b7b47d09821c16960822e7ed`).
- **`[5/6]` True Host Crash (`SIGKILL val-3 + kms-3` on `bkk11`) & Recovery:** Killed both processes at `val-0 height=10`. Surviving 3-of-4 (`bkk06`/`bkk07`/`bkk08`) advanced cleanly `10 → 16` (`nullified_slots: 0 → 14`) with 3-of-4 remote KMS quorum signing. Restarted `kms-3` + `val-3` caught up immediately via `BlockSync` (`height=18` vs `val-0 height=17`) with zero equivocation faults.
- **`[6/6]` Triple Live Bonsai-Signed Epoch Rollover:**
  - Epoch `0 → 1` at `view=64` (`02:40:43Z`, `registered_validators=4`)
  - Epoch `1 → 2` at `view=128` (`02:42:19Z`, `registered_validators=4`)
  - Epoch `2 → 3` at `view=192` (`02:43:55Z`, `registered_validators=4`)
  - Verified bit-exact 4-host parity at `height=165, view=181, current_epoch=2`:
    - `latest_app_hash_hex`: `c56aa64eac2277471ad6df3591b4948939781a2a54b7912e3f5444943abd48b7`
    - `latest_header_digest_hex`: `6e8e75faad23e003bf34553609f66169291b879bb9bbf70a6ebca1ab798247a3`
  - Sustained `block_ms ≈ 2.6–3.0 ms` through `height=170+`.
- **Host Cleanup Verified:** `0` stray rehearsal processes, `/tmp/penumbra2-mainnet-rehearsal` removed, and `0` temporary `nftables` rules remaining on all 4 physical hosts (`bkk06`, `bkk07`, `bkk08`, `bkk11`).

---

## 5. Phase 5 — Live CT 1120 Upgrade & Cross-Chain Invariant Audit

### CT 1120 (`pq.penumbra2.rotko.net`) Upgrade Continuity
- Backup saved at `/opt/penumbra2/pd.bak-pre-mainnet-ready`.
- Pre-restart: `current_height=432534`, `current_view=4486`, `simplex_epoch=8`, `available_rotation_epochs=[1..8]`.
- Post-restart (`T+0s` / `T+4s`): `current_height=432549 → 432551`, `current_view=4501 → 4503`, `simplex_epoch=8`, `available_rotation_epochs=[1..8]`.
- All **14/14** `penumbra2-*` systemd units `active running` (including `penumbra2-pd`, `penumbra2-veil`, `penumbra2-live-bots`, and all bridge relayers).

### Live `mainnet-invariant-check.py` Output (Exit Code `0`)
```text
=== 1. Public RPC Lockdown & Bridge Status ===
  height=432553 view=4505 simplex_epoch=8 rot=[1, 2, 3, 4, 5, 6, 7, 8]
  public POST /pq/devnet_faucet -> HTTP 404 (PASS)
  public POST /faucet -> HTTP 404 (PASS)
  public POST /sign_withdrawal -> HTTP 404 (PASS)
  public POST /bridge/eth/bootstrap -> HTTP 404 (PASS)
  public POST /bridge/dot/bootstrap -> HTTP 404 (PASS)

=== 2. Outbound Burn Solvency & Multi-Chain wUM Contracts ===
  eth-sepolia        minter=OK guardian=OK paused=False supply=0 burned=0 relayer_gas=0.004000
  base-sepolia       minter=OK guardian=OK paused=False supply=1000000 burned=1000000 relayer_gas=0.004999
  arb-sepolia        minter=OK guardian=OK paused=False supply=0 burned=0 relayer_gas=0.005000
  bsc-testnet        minter=OK guardian=OK paused=False supply=0 burned=0 relayer_gas=0.015000
  injective-testnet  minter=OK guardian=OK paused=False supply=0 burned=0 relayer_gas=0.500000
  polkadot-paseo     minter=OK guardian=OK paused=False supply=3000000 burned=3000000 relayer_gas=24.706233

=== 3. Paseo PolkaVM V2 Zero-Guardian Verifier ===
  verifier=0x67ce24f1a7b6fbfaa457860745f3067b4f732b42 chain_id=420420417 epoch=4 (lag=4) validators=7 processed=1 paused=False

=== 4. CT 1120 Loopback Admin & Systemd Health ===
  admin listener: LISTEN 0      1024       127.0.0.1:26659      0.0.0.0:*
  systemd units: 14 total, 14 active

=== SUMMARY ===
  ALL MAINNET INVARIANT CHECKS PASSED!
```

---

## 6. Reproducible Mainnet Genesis & Launch Runbook

1. **Build hardened binary (zero `devnet-experimental` features):**
   ```bash
   cargo build --release -p pd --bin pd --no-default-features --features download-proving-keys
   ```
2. **Generate isolated per-operator keys on each validator host (never share seeds):**
   ```bash
   pd pq-keygen --validator-id <INDEX> --seed-out /etc/penumbra2/val.seed --epoch-upper-depth <DEPTH>
   pd kms-keygen --key-file /etc/penumbra2/kms.key
   ```
   Collect only public JSON bundles into `validators-public.json` and `validator-kms-keys.json`.
3. **Firewall rules (per validator):** Allow TCP P2P port (`26656`) from validator peers; restrict KMS port (`26660`) strictly to the paired validator IP; keep `--admin-rpc-bind 127.0.0.1:26659` strictly loopback.
4. **Start KMS signer daemon (with `PENUMBRA_KMS_RPC_TOKEN`):**
   ```bash
   pd kms-signer --chain-id <CHAIN_ID> --key-file /etc/penumbra2/kms.key \
     --bind <VALIDATOR_IP>:26660 --watermark-file /var/lib/penumbra2/kms_hwm.json
   ```
5. **Start validator with `PENUMBRA_MAINNET_MODE=1`:**
   - Set `PENUMBRA_MAINNET_MODE=1`, `PENUMBRA_ADMIN_TOKEN`, `PENUMBRA_KMS_RPC_TOKEN`, `PENUMBRA_VALIDATOR_KEYS_FILE`, and `PENUMBRA_CORS_ORIGINS`.
   - Pass `--validator-index`, `--p2p-bind`, `--peers`, `--validator-seed-file`, `--validators-public-file`, `--zoda-k`, `--genesis-unix-ms`, `--epoch-upper-depth`.
6. **Deploy trustless bridge verifiers:** Deploy PolkaVM V2 on Polkadot Asset Hub mainnet, hand off `wUM.setMinter(verifier)`, and point `penumbra2-relay-wum.service` at the verifier.
7. **Continuous monitoring:** Run [`scripts/mainnet-invariant-check.py`](file:///steam/rotko/penumbra/scripts/mainnet-invariant-check.py) on a 5-minute alert loop checking supply/burn parity, epoch lag, `paused=False`, relayer gas balances, loopback admin binding, and zero equivocation faults.

---

## 7. Remaining External Pre-Mainnet Sign-Off Gates

These cannot be completed solely by internal automation and **must** be signed off before locking real mainnet TVL:
1. **Independent third-party security audits:**
   - Cryptography & ZK soundness review of `penumbra-pq-pool` (Ligerito BCS/QROM proof scheme & circuit constraints) and `zoda_mpc`.
   - Consensus & networking audit of `penumbra-consensus-simplex` (`replicated.rs`, Bonsai epoch rollover, HWM anti-equivocation, `pq_transport`).
   - Smart-contract audit of `pq-bridge-polkavm`, `pq-bridge-contract`, and `wUM` / `VaultV2` Solidity contracts.
2. **Formal QROM BCS soundness proof review** by an external cryptographer.
3. **Eliminate remaining EVM hot-EOA minters:** Deploy trustless **Arbitrum Stylus** / mainnet EVM verifiers so Base, Arbitrum, Ethereum, BSC, and Injective match Paseo's zero-hot-EOA PolkaVM V2 trust model.
4. **Hardware Gnosis Safe guardian handoff:** Transfer all contract `guardian`/`owner` roles from single deployer EOAs to hardware-backed multisigs with timelocks.
5. **72-hour multi-operator soak:** Run a continuous 4–7 validator physical soak across independent operators under realistic DEX + bridge traffic and periodic chaos drills before genesis.
6. **Git release hygiene:** Review, commit, and tag clean release branches in `/steam/rotko/penumbra` and `/steam/rotko/penumbra-web` (avoiding uncommitted worktree state in production builds).
