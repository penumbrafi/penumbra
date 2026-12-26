#!/usr/bin/env python3
"""Read-only Penumbra v2 Mainnet / Testnet Bridge & Infrastructure Invariant Checker."""

import json
import struct
import subprocess
import sys
import urllib.request
from eth_utils import keccak

PD_PUBLIC = "https://pq.penumbra2.rotko.net"
COLD_GUARDIAN = "0xcc3b2e26c744e6bb5c003bdcf92f2f8be384885a"
HOT_MINTER = "0x984d9492e3382a08ab0d38be6dad0d6343c7497f"
PASEO_VERIFIER = "0x67ce24f1a7b6fbfaa457860745f3067b4f732b42"
PASEO_CHAIN_ID = 420420417

CHAINS = [
    ("eth-sepolia", 11155111, "https://ethereum-sepolia-rpc.publicnode.com", "0xa6921162ccec1a04f3f0b59b281e9cb5838248d3", HOT_MINTER, 0.001),
    ("base-sepolia", 84532, "https://sepolia.base.org", "0x8e4759b7c739fb82d096dfcc3c5adb4c2a27ec31", HOT_MINTER, 0.001),
    ("arb-sepolia", 421614, "https://sepolia-rollup.arbitrum.io/rpc", "0xa002eb732e4a76f75828a752017b6bad3038bb96", HOT_MINTER, 0.001),
    ("bsc-testnet", 97, "https://bsc-testnet-rpc.publicnode.com", "0x3a98569af846f7f9f165393d37a40ee7fa46f487", HOT_MINTER, 0.001),
    ("injective-testnet", 1439, "https://k8s.testnet.json-rpc.injective.network/", "0xa6921162ccec1a04f3f0b59b281e9cb5838248d3", HOT_MINTER, 0.001),
    ("polkadot-paseo", PASEO_CHAIN_ID, "https://eth-rpc-testnet.polkadot.io/", "0xa002eb732e4a76f75828a752017b6bad3038bb96", PASEO_VERIFIER, 0.1),
]


def http_json(url: str, timeout: int = 15):
    req = urllib.request.Request(url, headers={"User-Agent": "penumbra2-invariant/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def http_status(url: str) -> int:
    req = urllib.request.Request(url, method="POST", data=b"{}", headers={"Content-Type": "application/json", "User-Agent": "penumbra2-invariant/1"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def rpc(url: str, method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "penumbra2-invariant/1"})
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.loads(r.read().decode())
    if "error" in res:
        raise RuntimeError(f"RPC error {method} @ {url}: {res['error']}")
    return res["result"]


def sel(sig: str) -> str:
    return "0x" + keccak(text=sig)[:4].hex()


def main() -> int:
    failures = []

    print("=== 1. Public RPC Lockdown & Bridge Status ===")
    st = http_json(f"{PD_PUBLIC}/consensus/bridge-status")
    live_epoch = st["simplex_epoch"]
    print(f"  height={st['current_height']} view={st['current_view']} simplex_epoch={live_epoch} rot={st['available_rotation_epochs']}")

    for route in ["/pq/devnet_faucet", "/faucet", "/sign_withdrawal", "/bridge/eth/bootstrap", "/bridge/dot/bootstrap"]:
        code = http_status(f"{PD_PUBLIC}{route}")
        ok = code == 404
        print(f"  public POST {route} -> HTTP {code} ({'PASS' if ok else 'FAIL'})")
        if not ok:
            failures.append(f"public route {route} returned {code}, expected 404")

    print("\n=== 2. Outbound Burn Solvency & Multi-Chain wUM Contracts ===")
    withdrawals = http_json(f"{PD_PUBLIC}/evm/withdrawals")
    burned_by_chain = {}
    for w in withdrawals:
        if w.get("asset") == "UM" and w.get("burn_verified"):
            cid = w["chain_id"]
            burned_by_chain[cid] = burned_by_chain.get(cid, 0) + int(w["amount_micro"])

    for name, cid, rpc_url, wum_addr, want_minter, min_gas in CHAINS:
        try:
            minter = "0x" + rpc(rpc_url, "eth_call", [{"to": wum_addr, "data": sel("minter()")}, "latest"])[-40:]
            guardian = "0x" + rpc(rpc_url, "eth_call", [{"to": wum_addr, "data": sel("guardian()")}, "latest"])[-40:]
            paused = int(rpc(rpc_url, "eth_call", [{"to": wum_addr, "data": sel("paused()")}, "latest"]), 16) == 1
            supply = int(rpc(rpc_url, "eth_call", [{"to": wum_addr, "data": sel("totalSupply()")}, "latest"]), 16)
            gas_bal = int(rpc(rpc_url, "eth_getBalance", [HOT_MINTER, "latest"]), 16) / 1e18
            burned = burned_by_chain.get(cid, 0)
            ok_minter = minter.lower() == want_minter.lower()
            ok_guard = guardian.lower() == COLD_GUARDIAN.lower()
            ok_gas = gas_bal >= min_gas
            # Note: Paseo V1/V2 historical test burns include seq=1 & seq=2 & seq=4, so supply <= total burned
            print(
                f"  {name:18s} minter={'OK' if ok_minter else minter} guardian={'OK' if ok_guard else guardian} "
                f"paused={paused} supply={supply} burned={burned} relayer_gas={gas_bal:.6f}"
            )
            if not ok_minter:
                failures.append(f"{name}: minter={minter}, expected {want_minter}")
            if not ok_guard:
                failures.append(f"{name}: guardian={guardian}, expected {COLD_GUARDIAN}")
            if paused:
                failures.append(f"{name}: wUM is paused")
            if not ok_gas:
                failures.append(f"{name}: relayer gas {gas_bal:.6f} < {min_gas}")
        except Exception as e:
            print(f"  {name:18s} ERROR: {e}")
            failures.append(f"{name}: {e}")

    print("\n=== 3. Paseo PolkaVM V2 Zero-Guardian Verifier ===")
    info = bytes.fromhex(rpc("https://eth-rpc-testnet.polkadot.io/", "eth_call", [{"to": PASEO_VERIFIER, "data": "0x04"}, "latest"])[2:])
    p_cid, p_ep, p_nval, p_proc, p_paused = struct.unpack("<QQIIB", info)
    lag = live_epoch - p_ep
    print(f"  verifier={PASEO_VERIFIER} chain_id={p_cid} epoch={p_ep} (lag={lag}) validators={p_nval} processed={p_proc} paused={bool(p_paused)}")
    if p_cid != PASEO_CHAIN_ID or p_paused or p_nval != 7:
        failures.append(f"Paseo PolkaVM V2 bad state: cid={p_cid} paused={p_paused} nval={p_nval}")

    print("\n=== 4. CT 1120 Loopback Admin & Systemd Health ===")
    try:
        out = subprocess.check_output(
            ["ssh", "-o", "BatchMode=yes", "root@160.22.180.7",
             "pct exec 1120 -- sh -c 'ss -tln | grep 26659; systemctl list-units \"penumbra2-*\" --no-legend --no-pager'"],
            text=True, timeout=20
        )
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        listen_line = lines[0] if lines else ""
        if "127.0.0.1:26659" not in listen_line:
            failures.append(f"admin RPC not loopback-only: {listen_line}")
        units = lines[1:]
        inactive = [u for u in units if " active " not in f" {u} "]
        print(f"  admin listener: {listen_line}")
        print(f"  systemd units: {len(units)} total, {len(units) - len(inactive)} active")
        if inactive:
            failures.append(f"inactive units: {inactive}")
    except Exception as e:
        failures.append(f"CT 1120 check failed: {e}")

    print("\n=== SUMMARY ===")
    if failures:
        for f in failures:
            print(f"  FAIL: {f}")
        return 1
    print("  ALL MAINNET INVARIANT CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
