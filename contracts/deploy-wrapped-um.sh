#!/usr/bin/env bash
set -euo pipefail

# Deploy hardened PenumbraWrappedUM.sol (V2, 6-decimal wUM ERC-20) linked to the existing
# PenumbraV2BridgeVaultV2 on one or all 6 supported testnets.
#
# Usage:
#   DEPLOYER_PRIVATE_KEY=0x... ./deploy-wrapped-um.sh [all|eth-sepolia|base-sepolia|arb-sepolia|bsc-testnet|injective-testnet|polkadot-paseo]
#
# Optional:
#   GUARDIAN_ADDRESS=0x...     (cold admin; defaults to deployer address)
#   MINTER_ADDRESS=0x...       (rate-limited hot relayer or PQ verifier; defaults to guardian)
#   MINT_CAP_MICRO=100000000000  (rolling cap in micro-wUM; default 100,000 wUM)
#   RATE_WINDOW_SECS=3600        (rolling window in seconds; default 3600s = 1h)
#   RPC_URL=https://...          (overrides RPC when deploying a single chain)

TARGET="${1:-all}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
OUT_JSON="$BUILD_DIR/wrapped-um-deployments.json"

if [[ -z "${DEPLOYER_PRIVATE_KEY:-}" ]]; then
  echo "Error: set DEPLOYER_PRIVATE_KEY=0x... (funded with testnet native gas)" >&2
  exit 1
fi

mkdir -p "$BUILD_DIR"
echo "==> Compiling PenumbraWrappedUM.sol (V2 hardened)..."
solc --evm-version paris --optimize --bin --abi "$SCRIPT_DIR/PenumbraWrappedUM.sol" -o "$BUILD_DIR" --overwrite

BYTECODE="0x$(cat "$BUILD_DIR/PenumbraWrappedUM.bin")"
DEPLOYER="$(cast wallet address --private-key "$DEPLOYER_PRIVATE_KEY")"
GUARDIAN="${GUARDIAN_ADDRESS:-$DEPLOYER}"
MINTER="${MINTER_ADDRESS:-$GUARDIAN}"
MINT_CAP_MICRO="${MINT_CAP_MICRO:-100000000000}"
RATE_WINDOW_SECS="${RATE_WINDOW_SECS:-3600}"

if [[ "$TARGET" == "all" ]]; then
  NETWORKS=(eth-sepolia base-sepolia arb-sepolia bsc-testnet injective-testnet polkadot-paseo)
else
  NETWORKS=("$TARGET")
fi

ENV_LINES=()
JSON_ENTRIES=()

for NETWORK in "${NETWORKS[@]}"; do
  case "$NETWORK" in
    eth-sepolia)
      DEFAULT_RPC="https://ethereum-sepolia-rpc.publicnode.com"
      CHAIN_ID=11155111
      VAULT="0x982494c173b3482821d8b2e845f044704d24fb57"
      ;;
    base-sepolia)
      DEFAULT_RPC="https://sepolia.base.org"
      CHAIN_ID=84532
      VAULT="0x982494c173b3482821d8b2e845f044704d24fb57"
      ;;
    arb-sepolia)
      DEFAULT_RPC="https://sepolia-rollup.arbitrum.io/rpc"
      CHAIN_ID=421614
      VAULT="0x982494c173b3482821d8b2e845f044704d24fb57"
      ;;
    bsc-testnet)
      DEFAULT_RPC="https://bsc-testnet-rpc.publicnode.com"
      CHAIN_ID=97
      VAULT="0xe22b4d203b36729ab58686bcd648b85ded3e141b"
      ;;
    injective-testnet)
      DEFAULT_RPC="https://k8s.testnet.json-rpc.injective.network/"
      CHAIN_ID=1439
      VAULT="0xe22b4d203b36729ab58686bcd648b85ded3e141b"
      ;;
    polkadot-paseo)
      DEFAULT_RPC="https://eth-rpc-testnet.polkadot.io/"
      CHAIN_ID=420420417
      VAULT="0x982494c173b3482821d8b2e845f044704d24fb57"
      ;;
    *)
      echo "Unknown network: $NETWORK" >&2
      exit 1
      ;;
  esac

  RPC="${RPC_URL:-$DEFAULT_RPC}"
  if [[ "$TARGET" == "all" ]]; then
    RPC="$DEFAULT_RPC"
  fi
  CONSTRUCTOR_ARGS="$(cast abi-encode "constructor(address,address,address,uint256,uint64)" "$VAULT" "$GUARDIAN" "$MINTER" "$MINT_CAP_MICRO" "$RATE_WINDOW_SECS" | sed 's/^0x//')"

  echo "==> Deploying PenumbraWrappedUM V2 (wUM) to $NETWORK (chainId=$CHAIN_ID, vault=$VAULT, minter=$MINTER, cap=$MINT_CAP_MICRO/${RATE_WINDOW_SECS}s)"
  RECEIPT="$(cast send --json --rpc-url "$RPC" --private-key "$DEPLOYER_PRIVATE_KEY" --create "${BYTECODE}${CONSTRUCTOR_ARGS}")"
  ADDR="$(echo "$RECEIPT" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('contractAddress',''))")"
  TXH="$(echo "$RECEIPT" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('transactionHash',''))")"
  if [[ -z "$ADDR" ]]; then
    echo "ERROR: missing contractAddress on $NETWORK: $RECEIPT" >&2
    exit 1
  fi
  echo "    Deployed wUM V2: $ADDR (tx=$TXH)"
  ENV_LINES+=("PENUMBRA_WUM_ADDR_${CHAIN_ID}=${ADDR}")
  JSON_ENTRIES+=("  \"${NETWORK}\": {\"chain_id\": ${CHAIN_ID}, \"vault\": \"${VAULT}\", \"guardian\": \"${GUARDIAN}\", \"minter\": \"${MINTER}\", \"mint_cap_micro\": ${MINT_CAP_MICRO}, \"rate_window_secs\": ${RATE_WINDOW_SECS}, \"wum_contract\": \"${ADDR}\", \"tx_hash\": \"${TXH}\"}")
done

{
  echo "{"
  for i in "${!JSON_ENTRIES[@]}"; do
    sep=","
    if [[ "$i" -eq "$(( ${#JSON_ENTRIES[@]} - 1 ))" ]]; then sep=""; fi
    echo "${JSON_ENTRIES[$i]}${sep}"
  done
  echo "}"
} > "$OUT_JSON"

echo ""
echo "==> Wrote $OUT_JSON"
echo "==> Add these env vars to penumbra2-pd.service (and relayers):"
for line in "${ENV_LINES[@]}"; do
  echo "$line"
done
