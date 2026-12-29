# Bridges & Canonical Assets

Penumbra v2 keeps cross-chain assets explicit by origin chain while routing
every external mint through a single compiler-enforced safety boundary.

---

## 1. Canonical Asset Naming (No Ambiguous Wrappers)

Native Penumbra v2 assets carry **no redundant `p`-prefix**, and bridged
testnet or secondary-chain tokens state their origin explicitly so markets
reflect real scarcity and provenance:

| Asset | Origin | Notes |
|---|---|---|
| `UM` | Native Penumbra v2 | Staking, governance, and refundable ZODA DA pin deposits |
| `USDC` / `USDT` | Canonical stablecoins | Primary quote currencies for DEX, intents, and Syndicate Rollups |
| `TAZ` / `ZEC` | Zcash (testnet / mainnet) | Bridged via 67-of-100 threshold custody (replaces legacy `opZEC` naming) |
| `BTC` | Bitcoin | Bridged via 67-of-100 Taproot threshold custody |
| `sepETH` | Ethereum Sepolia | Explicitly marks testnet origin separate from mainnet `ETH` |
| `tBNB` | BNB Smart Chain Testnet | Priced by real testnet availability & liquidity |

---

## 2. Single Interop Manhole (`InteropTurnstile`)

Every external bridge or light-client handler in `pd` MUST pass inbound mints
through **`InteropTurnstile`** (`mint_via_interop_turnstile`) before mutating
a single byte of shielded pool state:

- **Strict origin allowlist:** Rejects unauthorized `(chain_id, denom)` pairs.
- **Global nullifier uniqueness:** Cross-checked against both
  `InteropTurnstile::claimed_nullifiers` and `evm_qmdb` (`interop/nf/<hex>`),
  eliminating cross-bridge double-mints.
- **Rolling epoch velocity & supply breakers:** Automatically pauses a bucket
  (`HTTP 429` / `403`) if an anomalous inflow exceeds epoch velocity or supply
  caps.
- **Exported `wUM` backing:** Inbound `UM` returns cannot exceed tracked
  outbound exports for that chain.

Inspect live circuit-breaker state and caps at any time:

```bash
curl -fsS https://pq.penumbra2.rotko.net/interop/turnstile | jq
```

---

## 3. Tempo Commonware Finality Light Client (`/bridge/tempo/*`)

Because **Tempo** runs Commonware Simplex with DKG resharing under a constant
96-byte BLS12-381 `MinSig` network identity, Penumbra v2 verifies Tempo's
**134-byte finality certificates** directly in two BLS pairings (~1.5 ms, zero
Beacon sync committees):

- Accepts both **native TIP-20 `TransferWithMemo` receipt MPT proofs** and
  **`PenumbraV2BridgeVaultV2` EIP-1186 storage proofs**.
- Canonical endpoints: `/bridge/tempo/status`, `/bridge/tempo/register-claim`,
  `/bridge/tempo/header`, and `/bridge/tempo/prove-deposit`.
- Pairs directly with multi-rail **MPP / HTTP `402`** (`method="tempo"` +
  `method="penumbra"`), letting competing solvers bridge Tempo `USDC`/`pathUSD`
  payments into shielded Penumbra notes in ~500 ms.

---

## 4. EVM / BSC QMDB Proofs & 67-of-100 Threshold Custody

- **EVM & BSC (`IBC v2`):** Outbound packets commit into `evm_qmdb` (sequential
  log + BLAKE3 MMR) anchored in `SimplexBlockHeader.app_state_root` for compact
  inclusion proofs on EVM / PolkaVM contracts.
- **Zcash & Bitcoin:** Bridged through isolated `pd custody-node` signers and
  a keyless `pd custody-coordinator` (see
  [External KMS & 67-of-100 Custody](../custody/kms_and_threshold.md)).
