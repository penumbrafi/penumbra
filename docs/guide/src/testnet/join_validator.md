# Join the Network

Joining `penumbra2-testnet` (and future mainnet, using the exact same flow)
takes **two commands** and requires **zero stake and zero peer whitelisting**
to start syncing. Your node boots in permissionless observer mode, verifying
every block's ZODA data-availability root and `> 2/3` post-quantum Simplex
quorum certificate cryptographically.

## 1. Quickstart (Two Commands)

```bash
# 1. Bootstrap config, isolated 0600 keys, and ready-to-install systemd units
pd simplex-join https://pq.penumbra2.rotko.net \
  --home /var/lib/penumbra2 \
  --moniker my-node

# 2. Start syncing immediately (no stake required)
pd simplex-start --home /var/lib/penumbra2
```

What `pd simplex-join` creates in `/var/lib/penumbra2` (mode `0700`):

- `node.toml` — self-contained node configuration loaded automatically by `pd simplex-start --home`
- `validators-public.json` — active public validator set fetched from `GET /network/bootstrap`
- `validator-public.json` — your public keys and metadata (safe to share; zero secrets)
- `validator.seed`, `kms.key`, `kms.token`, `kms.env` — isolated private keys (all `chmod 0600`; never overwritten by `--force`)
- `systemd/penumbra2-kms.service` & `systemd/penumbra2-pd.service` — ready-to-install units with **zero placeholders**

Verify your node is syncing:

```bash
curl -fsS http://127.0.0.1:26657/status | jq '{chain_id, role, height, epoch, verified_blocks, note_count}'
```

Healthy observer output shows `role: "observer"`, `height` tracking the
network tip, and `verified_blocks` incrementing on every finalized block.

## 2. Run with systemd

Pass `--systemd-install` to `pd simplex-join` (or copy the generated units
manually) and enable both services:

```bash
sudo cp /var/lib/penumbra2/systemd/penumbra2-*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now penumbra2-kms penumbra2-pd
```

To customize the Linux service user or binary path during join:

```bash
pd simplex-join https://pq.penumbra2.rotko.net \
  --home /var/lib/penumbra2 \
  --moniker my-node \
  --external-address <YOUR_PUBLIC_IP>:26660 \
  --systemd-user penumbra \
  --pd-bin /usr/local/bin/pd \
  --systemd-install
```

The generated KMS unit always uses loopback `--bind 127.0.0.1:26690` with bearer
auth from `EnvironmentFile=/var/lib/penumbra2/kms.env`.

## 3. Promote to Active Validator

The promotion flow is identical on testnet and mainnet — joining never grants
free tokens or privileged access:

1. Fund your operator wallet on-chain (on testnet you may use your own stake or
   community-delegated stake; on mainnet acquire and delegate `UM`).
2. Publish your validator definition on-chain:
   ```bash
   pcli validator definition template --file validator.toml
   # Edit moniker / description / website / external address, then upload:
   pcli validator definition upload --file validator.toml
   ```
3. Delegate stake to your validator identity key:
   ```bash
   pcli tx delegate <AMOUNT>um --to <YOUR_VALIDATOR_IDENTITY_KEY>
   ```
4. Your public consensus metadata is already saved in
   `/var/lib/penumbra2/validator-public.json` (zero private keys). Never share
   `validator.seed`, `kms.key`, or `kms.token`.

## 4. Hardware Sizing & Network Ports

| Profile | Throughput Target (2 s slot) | CPU | RAM | Disk | Bandwidth |
|---|---:|---|---|---|---|
| **Default caps (`64 tx / 8 MiB`)** | `32 TPS` (~3–5× v1) | `4–8 vCPU` | `8–16 GiB` | SSD / NVMe (100+ GB) | `100 Mbps` symmetric |
| **Raised caps (`256 tx / 32 MiB`)** | `100+ TPS` (`105.69 TPS` measured) | `16–32 modern cores` | `16–32 GiB` | NVMe (500+ GB) | `200+ Mbps` symmetric |

Firewall ports:
- `26660/tcp` — **PQ3 P2P consensus** (`ML-KEM-768 + X25519 + ChaCha20-Poly1305`, mutually Bonsai-authenticated). Open to peers when running as a validator.
- `26657/tcp` — **PQ HTTP RPC / Status** (bind to `127.0.0.1` or put behind a reverse proxy with TLS).
- `18080/tcp` — **gRPC / gRPC-Web** (optional public endpoint behind TLS).
- `26661/tcp` — **Tendermint-compatible JSON-RPC bridge** for Hermes / `07-tendermint` IBC relayers (keep private or rate-limited).
- `26690/tcp` — **External KMS signer** — **never expose publicly**; keep strictly on loopback or private WireGuard/mTLS.

## 5. Runtime Tuning Knobs

| Env Variable | Default | Allowed Range | Effect |
|---|---:|---|---|
| `PENUMBRA_MAX_BLOCK_PQ_TXS` | `64` | `1..=1024` | Max PQ transactions per block; excess rolls cleanly to the next block |
| `PENUMBRA_MAX_BLOCK_PQ_BYTES` | `8388608` (`8 MiB`) | `512 KiB..=32 MiB` | Max total PQ tx bytes per block |
| `PENUMBRA_PQ_EPOCH_BLOCKS` | `1800` (~1 h @ 2 s) | `>= 1` | Blocks per Tachyon epoch rollover |
| `PENUMBRA_FAUCET_RPM` | `30` | `>= 0` (`0` = off) | Sliding-window rate limit on `POST /faucet` (disabled on mainnet) |
| `PENUMBRA_SUBMIT_RPS` | `256` | `>= 0` (`0` = off) | Sliding-window rate limit on `POST /submit_tx` |

## 6. Manual Key Generation (Advanced)

If you prefer managing keys and configs outside `pd simplex-join`:

```bash
mkdir -p /var/lib/penumbra2 && chmod 0700 /var/lib/penumbra2
pd pq-keygen --validator-id <INDEX> --seed-out /var/lib/penumbra2/validator.seed --epoch-upper-depth 1
chmod 0600 /var/lib/penumbra2/validator.seed
pd kms-keygen --key-file /var/lib/penumbra2/kms.key
chmod 0600 /var/lib/penumbra2/kms.key
```
