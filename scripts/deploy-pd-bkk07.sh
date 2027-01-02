#!/usr/bin/env bash
# Package, build upgraded `pd` (Dec 20 HEAD + parallel pq_batch verifier) on
# bkk07 CT 977 (64 EPYC cores), and safely deploy to CT 1120 with backups.
#
# Usage: scripts/deploy-pd-bkk07.sh

set -euo pipefail

HOST="${P2_HOST:-bkk07}"
BUILD_CT="${P2_BUILD_CT:-977}"
NODE_CT="${P2_NODE_CT:-1120}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PENUMBRA_ROOT="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> Packaging penumbra (standalone — external deps come from crates.io)"
mkdir -p "$TMP/ws/penumbra"

rsync -a \
  --exclude='/target' \
  --exclude='/.git' \
  --exclude='/.gamb' \
  --exclude='/docs' \
  --exclude='/fv/.lake' \
  --exclude='/qa' \
  "$PENUMBRA_ROOT/" "$TMP/ws/penumbra/"

tar -C "$TMP/ws" -czf "$TMP/penumbra-pd.tgz" .
ls -lh "$TMP/penumbra-pd.tgz"
scp -q "$TMP/penumbra-pd.tgz" "$HOST:/tmp/penumbra-pd.tgz"

echo "==> Building pd (release, RUSTFLAGS=-C target-cpu=native) on $HOST CT $BUILD_CT"
ssh "$HOST" "pct push $BUILD_CT /tmp/penumbra-pd.tgz /tmp/penumbra-pd.tgz && rm -f /tmp/penumbra-pd.tgz && pct exec $BUILD_CT -- bash -c '
  set -e
  mkdir -p /root/penumbra-pd-build
  cd /root/penumbra-pd-build
  rm -rf penumbra deps
  tar xzf /tmp/penumbra-pd.tgz
  rm -f /tmp/penumbra-pd.tgz
  . /root/.cargo/env
  cd /root/penumbra-pd-build/penumbra
  RUSTFLAGS=\"-C target-cpu=native\" cargo build --release -p pd
' && pct pull $BUILD_CT /root/penumbra-pd-build/penumbra/target/release/pd /tmp/pd.new"

echo "==> Deploying upgraded pd to $HOST CT $NODE_CT (with backups)"
ssh "$HOST" "pct push $NODE_CT /tmp/pd.new /tmp/pd.new && rm -f /tmp/pd.new && pct exec $NODE_CT -- bash -c '
  set -e
  TS=\$(date +%Y%m%d-%H%M%S)
  cp /opt/penumbra2/pd \"/opt/penumbra2/pd.bak-\${TS}\"
  [ -f /opt/penumbra2/data-testnet/pq_pool_state.postcard ] && cp /opt/penumbra2/data-testnet/pq_pool_state.postcard \"/opt/penumbra2/data-testnet/pq_pool_state.postcard.bak-\${TS}\" || true
  chmod 0755 /tmp/pd.new
  systemctl stop penumbra2-pd
  mv /tmp/pd.new /opt/penumbra2/pd
  systemctl start penumbra2-pd
  sleep 5
  systemctl is-active penumbra2-pd
  H1=\$(curl -fsS http://127.0.0.1:26657/status | python3 -c \"import json,sys; print(json.load(sys.stdin)[\\\"height\\\"])\")
  sleep 3
  H2=\$(curl -fsS http://127.0.0.1:26657/status | python3 -c \"import json,sys; print(json.load(sys.stdin)[\\\"height\\\"])\")
  echo \"CT 1120 height: \$H1 -> \$H2\"
  [ \"\$H2\" -gt \"\$H1\" ] || { echo \"ERROR: height did not advance!\" >&2; exit 1; }
'"
echo "==> Done! CT 1120 is live on Dec 20 HEAD + parallel pq_batch verifier."
