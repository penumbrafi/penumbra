#!/usr/bin/env bash
# Package, build, fund (via real v1 -> v2 consensus migration), and run `p2-arena`
# on bkk07 CT 977 (64 EPYC cores, 128 GiB RAM) targeting live penumbra2-testnet
# (CT 1120 at http://10.7.0.220:26657).
#
# By default pins pq-pool to `d50eacd32` and ligerito to `508eb64` to match the
# running Dec 14 `pd` binary on CT 1120 (override with P2_PQ_REF / P2_LIGERITO_REF,
# or pass `WORKTREE` to build against local HEAD).
#
# Usage:
#   P2_TREASURY_SEED=... P2_SKIP_FUND=1 scripts/run-p2-arena-bkk07.sh arena --rpc http://10.7.0.220:26657 --agents 16 --rounds 10 --levels 4
#   P2_SKIP_BUILD=1 scripts/run-p2-arena-bkk07.sh tps-ramp --rpc http://10.7.0.220:26657 --levels-csv 4,8,16,32,64 --stage-secs 15

set -euo pipefail

HOST="${P2_HOST:-bkk07}"
BUILD_CT="${P2_BUILD_CT:-977}"
NODE_CT="${P2_NODE_CT:-1120}"
P2_PQ_REF="${P2_PQ_REF:-d50eacd32}"
P2_LIGERITO_REF="${P2_LIGERITO_REF:-508eb64}"
P2_SKIP_BUILD="${P2_SKIP_BUILD:-0}"
P2_SKIP_FUND="${P2_SKIP_FUND:-0}"
V0_ADDR="penumbra187thj8fn6cmr7l0wkdslz00qryscevpalgg627jre825n8ku2zp8mgu793v0hjp4mp9nynyt59stgmlnlgemuu6dh9jxd506t2aqevgnuwgsjplkclsx5kvv63tq0g4mmryemw"
MIG_CHANNEL="18446744073709551615"
HERE="$(cd "$(dirname "$0")" && pwd)"
PENUMBRA_ROOT="$(cd "$HERE/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [[ "$P2_SKIP_BUILD" != "1" ]]; then
  echo "==> Packaging standalone p2-arena workspace (pq-pool=$P2_PQ_REF, ligerito=$P2_LIGERITO_REF)"
  mkdir -p "$TMP/ws/crates/pq" "$TMP/ws/ligerito" "$TMP/ws/mm-core" "$TMP/ws/terminator/terminatord/weights"
  if [[ "$P2_PQ_REF" == "WORKTREE" ]]; then
    cp -r "$PENUMBRA_ROOT/crates/pq/pq-pool" "$TMP/ws/crates/pq/pq-pool"
  else
    git -C "$PENUMBRA_ROOT" archive "$P2_PQ_REF" crates/pq/pq-pool | tar -C "$TMP/ws" -x
  fi
  cp -r "$PENUMBRA_ROOT/crates/pq/p2-arena" "$TMP/ws/crates/pq/p2-arena"
  cp -r /steam/rotko/terminator/mm-core/src "$TMP/ws/mm-core/src"
  cp /steam/rotko/terminator/mm-core/Cargo.toml "$TMP/ws/mm-core/Cargo.toml"
  cp /steam/rotko/terminator/terminatord/weights/cmm_zec_600_20000.json "$TMP/ws/terminator/terminatord/weights/"
  if [[ "$P2_LIGERITO_REF" == "WORKTREE" ]]; then
    cp -r /steam/rotko/ligerito/. "$TMP/ws/ligerito/"
    rm -rf "$TMP/ws/ligerito/target" "$TMP/ws/ligerito/.git"
  else
    git -C /steam/rotko/ligerito archive "$P2_LIGERITO_REF" | tar -C "$TMP/ws/ligerito" -x
  fi

  sed -i 's|/steam/rotko/terminator/mm-core|../../../mm-core|g' "$TMP/ws/crates/pq/p2-arena/Cargo.toml"
  sed -i 's|/steam/rotko/terminator/terminatord/weights/cmm_zec_600_20000.json|../../../../terminator/terminatord/weights/cmm_zec_600_20000.json|g' "$TMP/ws/crates/pq/p2-arena/src/main.rs"

  cat > "$TMP/ws/Cargo.toml" <<'TOML'
[workspace]
resolver = "2"
members = ["crates/pq/pq-pool", "crates/pq/p2-arena", "mm-core"]
exclude = ["ligerito"]

[workspace.package]
version = "0.1.0"
edition = "2021"
license = "MIT OR Apache-2.0"
authors = ["Penumbra Labs"]
repository = "https://github.com/penumbrafi/penumbra"
homepage = "https://penumbra.fi"

[workspace.dependencies]
ligerito = { path = "ligerito/ligerito", default-features = false, features = ["std", "prover", "hardware-accel", "postcard-serde"] }
ligerito-binary-fields = { path = "ligerito/ligerito-binary-fields" }
ligerito-wots = { path = "ligerito/ligerito-wots" }
postcard = { version = "1.1", features = ["alloc"] }
rand = "0.8.5"
serde = { version = "1.0.186", features = ["derive"] }
serde_json = "1.0.96"
sha2 = "0.10"
thiserror = "1.0"
hex = "0.4.3"

[profile.release]
opt-level = 3
lto = "thin"
TOML

  tar -C "$TMP/ws" -czf "$TMP/p2-arena.tgz" .
  scp -q "$TMP/p2-arena.tgz" "$HOST:/tmp/p2-arena.tgz"

  echo "==> Building p2-arena on $HOST CT $BUILD_CT (RUSTFLAGS=-C target-cpu=native)"
  ssh "$HOST" "pct push $BUILD_CT /tmp/p2-arena.tgz /tmp/p2-arena.tgz && rm -f /tmp/p2-arena.tgz && pct exec $BUILD_CT -- bash -c '
    set -e
    mkdir -p /root/p2-arena-build
    cd /root/p2-arena-build
    rm -rf crates mm-core terminator ligerito Cargo.toml
    tar xzf /tmp/p2-arena.tgz
    rm -f /tmp/p2-arena.tgz
    . /root/.cargo/env
    RUSTFLAGS=\"-C target-cpu=native\" cargo build --release -q -p p2-arena
  '"
else
  echo "==> Skipping remote build (P2_SKIP_BUILD=1)"
fi

CMD="${1:-}"
if [[ "$CMD" == "arena" || "$CMD" == "tps-ramp" ]]; then
  SEED="${P2_TREASURY_SEED:-run-$(date +%s)-$$}"
  if [[ "$P2_SKIP_FUND" != "1" ]]; then
    TREASURY_ADDR="$(ssh "$HOST" "pct exec $BUILD_CT -- /root/p2-arena-build/target/release/p2-arena treasury-addr --seed '$SEED'" | tr -d '[:space:]')"
    echo "==> Treasury v2 address ($SEED): $TREASURY_ADDR"

    echo "==> Funding Treasury via v1 faucet + consensus migration on $HOST CT $NODE_CT"
    ssh "$HOST" "pct exec $NODE_CT -- bash -s" <<EOF
set -euo pipefail
curl -fsS -X POST http://127.0.0.1:26657/faucet \
  -H 'Content-Type: application/json' \
  -d '{"address":"${V0_ADDR}","um":500000000000,"usdc":500000000000,"opzec":0,"pbtc":0}' >/dev/null
sleep 4
/opt/penumbra2/pcli --home /opt/penumbra2/v1-wallets/v0 view sync >/dev/null
/opt/penumbra2/pcli --home /opt/penumbra2/v1-wallets/v0 tx withdraw \
  --channel "${MIG_CHANNEL}" \
  --to "${TREASURY_ADDR}" \
  400000000000upenumbra >/dev/null
sleep 3
/opt/penumbra2/pcli --home /opt/penumbra2/v1-wallets/v0 view sync >/dev/null
/opt/penumbra2/pcli --home /opt/penumbra2/v1-wallets/v0 tx withdraw \
  --channel "${MIG_CHANNEL}" \
  --to "${TREASURY_ADDR}" \
  "400000000000transfer/channel-2/uusdc" >/dev/null

for i in \$(seq 1 20); do
  COUNT=\$(curl -fsS http://127.0.0.1:26657/migrate/info | python3 -c "import json,sys; d=json.load(sys.stdin); print(len({m['denom'] for m in d.get('minted',[]) if m.get('receiver')=='${TREASURY_ADDR}' and m.get('denom') in ('upenumbra','transfer/channel-2/uusdc')}))")
  if [[ "\$COUNT" -ge 2 ]]; then
    echo "    Both migrated Treasury notes confirmed on-chain!"
    exit 0
  fi
  sleep 1
done
echo "ERROR: timed out waiting for migrated Treasury notes on /migrate/info" >&2
exit 1
EOF
  else
    echo "==> Reusing funded Treasury seed=$SEED (P2_SKIP_FUND=1)"
  fi

  echo "==> Running: p2-arena $* --treasury-seed $SEED"
  ARGS=$(printf '%q ' "$@")
  ssh "$HOST" "pct exec $BUILD_CT -- /root/p2-arena-build/target/release/p2-arena $ARGS --treasury-seed '$SEED'"
else
  ARGS=$(printf '%q ' "$@")
  ssh "$HOST" "pct exec $BUILD_CT -- /root/p2-arena-build/target/release/p2-arena $ARGS"
fi
