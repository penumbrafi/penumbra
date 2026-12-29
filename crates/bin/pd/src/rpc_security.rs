//! Shared RPC authentication and admin-listener guardrails for `pd`.
//!
//! Enforces two independent defense-in-depth layers:
//! 1. **Structural listener separation:** Privileged/operator/devnet mutation routes are mounted
//!    ONLY on `--admin-rpc-bind` (default `127.0.0.1:26659`), never on the public PQ RPC listener.
//! 2. **Handler-level fail-closed auth:** Every privileged handler also runs
//!    [`require_privileged_caller`], accepting either a constant-time `PENUMBRA_ADMIN_TOKEN` match
//!    or a direct loopback TCP peer with zero reverse-proxy forwarding headers.
//!
//! Zero `.unwrap()` in non-test code.

use std::net::SocketAddr;

use anyhow::{bail, Result};
use axum::http::{header, HeaderMap, StatusCode};
use subtle::ConstantTimeEq;

/// Load optional admin bearer token from `PENUMBRA_ADMIN_TOKEN`.
pub fn load_admin_token_from_env() -> Option<String> {
    std::env::var("PENUMBRA_ADMIN_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Refuse binding the privileged admin listener to a non-loopback address unless
/// `PENUMBRA_ADMIN_TOKEN` is configured with at least 8 bytes.
pub fn validate_admin_bind(bind: SocketAddr, admin_token: Option<&str>) -> Result<()> {
    if !bind.ip().is_loopback() && admin_token.filter(|s| s.len() >= 8).is_none() {
        bail!(
            "refusing to bind admin RPC on non-loopback address {bind} without PENUMBRA_ADMIN_TOKEN (>= 8 chars) set"
        );
    }
    Ok(())
}

/// Fail-closed authorization guard for privileged node endpoints.
///
/// Permits ONLY:
/// 1. Constant-time match of `X-Penumbra-Admin-Token` or `Authorization: Bearer <token>` against
///    `admin_token` (`PENUMBRA_ADMIN_TOKEN`), OR
/// 2. Direct loopback TCP peer (`127.0.0.1` / `::1`) with NO reverse-proxy forwarding headers
///    (`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `X-Real-IP`).
pub fn require_privileged_caller(
    peer: SocketAddr,
    headers: &HeaderMap,
    admin_token: Option<&str>,
) -> std::result::Result<(), (StatusCode, String)> {
    let candidate = headers
        .get("x-penumbra-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
                .map(str::trim)
        });

    if let Some(expected) = admin_token.filter(|s| !s.is_empty()) {
        if let Some(got) = candidate {
            let exp_digest =
                penumbra_pq_pool::blake3_hash(b"penumbra2-admin-token-v1", expected.as_bytes());
            let got_digest =
                penumbra_pq_pool::blake3_hash(b"penumbra2-admin-token-v1", got.as_bytes());
            if bool::from(exp_digest.ct_eq(&got_digest)) {
                return Ok(());
            }
        }
        // Fail closed when PENUMBRA_ADMIN_TOKEN is configured: never fall back to loopback bypass.
        return Err((
            StatusCode::FORBIDDEN,
            "privileged endpoint requires valid admin token".to_string(),
        ));
    }

    let has_proxy_header = headers.contains_key("x-forwarded-for")
        || headers.contains_key("forwarded")
        || headers.contains_key("cf-connecting-ip")
        || headers.contains_key("x-real-ip")
        || headers.contains_key("via")
        || headers.contains_key("x-forwarded-host")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key("true-client-ip");
    let is_cross_origin_browser = headers.contains_key(header::ORIGIN)
        || headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"));
    if peer.ip().is_loopback() && !has_proxy_header && !is_cross_origin_browser {
        return Ok(());
    }

    Err((
        StatusCode::FORBIDDEN,
        "privileged endpoint requires direct localhost or valid admin token".to_string(),
    ))
}

/// Fail-closed policy gate for transactions submitted to public `POST /submit_tx`.
///
/// Rejects self-claimed mints/inflows that cannot be proven solely inside `tx_circuit`:
/// - Privileged mints (`FrostBridgeMint`, `IbcV2EvmMint`, `IbcV1Mint`, `IbcV1TimeoutRefund`,
///   `PoolMigrateIn`, `RelayerReward`)
/// - Unverified `DexSwapClaim` (swaps settle strictly via consensus `swap_output_notes`)
/// - Non-zero `DutchAuctionWithdraw` output mints
pub fn check_public_submit_tx_flows(
    tx: &penumbra_pq_pool::PqTransaction,
) -> std::result::Result<(), String> {
    if penumbra_pq_pool::tx_contains_privileged_mint(tx) {
        return Err(
            "privileged mint flows are forbidden on public /submit_tx; mints enter strictly via consensus or verified light clients"
                .to_string(),
        );
    }
    for flow in &tx.body.external_flows {
        match flow {
            penumbra_pq_pool::ExternalValueFlow::DexSwapClaim { .. } => {
                return Err(
                    "unverified DexSwapClaim is forbidden on public /submit_tx; swaps settle via consensus"
                        .to_string(),
                );
            }
            penumbra_pq_pool::ExternalValueFlow::DutchAuctionWithdraw { output_amount, .. }
                if *output_amount > 0 =>
            {
                return Err(
                    "unverified DutchAuctionWithdraw output mint is forbidden on public /submit_tx"
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn privileged_caller_auth_fails_closed() {
        let lo4: SocketAddr = "127.0.0.1:41234".parse().expect("lo4");
        let lo6: SocketAddr = "[::1]:41234".parse().expect("lo6");
        let remote: SocketAddr = "203.0.113.9:41234".parse().expect("remote");
        let empty = HeaderMap::new();

        // When admin_token is configured, missing/wrong token MUST fail closed even on loopback.
        assert!(require_privileged_caller(lo4, &empty, Some("secret")).is_err());
        assert!(require_privileged_caller(lo4, &empty, None).is_ok());
        assert!(require_privileged_caller(lo6, &empty, None).is_ok());
        // Cross-origin browser simple POSTs MUST fail closed on tokenless loopback.
        let mut xorigin = HeaderMap::new();
        xorigin.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(require_privileged_caller(lo4, &xorigin, None).is_err());
        let mut xsite = HeaderMap::new();
        xsite.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(require_privileged_caller(lo4, &xsite, None).is_err());

        assert!(require_privileged_caller(remote, &empty, Some("secret")).is_err());
        assert!(require_privileged_caller(remote, &empty, None).is_err());

        for hdr in [
            "x-forwarded-for",
            "forwarded",
            "cf-connecting-ip",
            "x-real-ip",
            "via",
            "x-forwarded-host",
            "x-forwarded-proto",
            "true-client-ip",
        ] {
            let mut proxied = HeaderMap::new();
            proxied.insert(hdr, HeaderValue::from_static("203.0.113.9"));
            assert!(
                require_privileged_caller(lo4, &proxied, Some("secret")).is_err(),
                "expected {hdr} to block loopback bypass"
            );
        }

        let mut short_bad_tok = HeaderMap::new();
        short_bad_tok.insert("x-penumbra-admin-token", HeaderValue::from_static("x"));
        assert!(require_privileged_caller(remote, &short_bad_tok, Some("secret")).is_err());

        let mut bad_tok = HeaderMap::new();
        bad_tok.insert("x-penumbra-admin-token", HeaderValue::from_static("wrong"));
        assert!(require_privileged_caller(remote, &bad_tok, Some("secret")).is_err());

        let mut empty_tok = HeaderMap::new();
        empty_tok.insert("x-penumbra-admin-token", HeaderValue::from_static(""));
        assert!(require_privileged_caller(remote, &empty_tok, Some("")).is_err());

        let mut good_tok = HeaderMap::new();
        good_tok.insert("x-penumbra-admin-token", HeaderValue::from_static("secret"));
        assert!(require_privileged_caller(remote, &good_tok, Some("secret")).is_ok());

        let mut bearer = HeaderMap::new();
        bearer.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer secret"));
        assert!(require_privileged_caller(remote, &bearer, Some("secret")).is_ok());
    }

    #[test]
    fn admin_bind_rejects_non_loopback_without_token() {
        let lo4: SocketAddr = "127.0.0.1:26659".parse().expect("lo4");
        let lo6: SocketAddr = "[::1]:26659".parse().expect("lo6");
        let any: SocketAddr = "0.0.0.0:26659".parse().expect("any");

        assert!(validate_admin_bind(lo4, None).is_ok());
        assert!(validate_admin_bind(lo6, None).is_ok());
        assert!(validate_admin_bind(any, None).is_err());
        assert!(validate_admin_bind(any, Some("")).is_err());
        assert!(validate_admin_bind(any, Some("short")).is_err());
        assert!(validate_admin_bind(any, Some("strong-token")).is_ok());
    }

    fn dummy_tx(external_flows: Vec<penumbra_pq_pool::ExternalValueFlow>) -> penumbra_pq_pool::PqTransaction {
        let body = penumbra_pq_pool::PqTransactionBody {
            profile: penumbra_pq_pool::SecurityProfile::Classical100,
            anchor_root: [0u8; 32],
            epoch: 0,
            nullifiers: vec![],
            output_commitments: vec![],
            swaps: vec![],
            external_flows,
            visible_balance: vec![],
            balance_slots: 0,
            spend_auth_comms: vec![],
        };
        let proof = penumbra_pq_pool::r1cs_proof::R1csProof {
            log_size: 16,
            log_inv_rate: 3,
            queries: 121,
            rounds: vec![],
            a_r: 0,
            b_r: 0,
            c_r: 0,
            eval_mask: 0,
            grind_bits: 0,
            grind_nonces: vec![],
            pcs: vec![],
        };
        penumbra_pq_pool::PqTransaction {
            body,
            spend_auths: vec![],
            proof,
            spend_auth_proof: None,
        }
    }

    #[test]
    fn public_submit_tx_blocks_self_mint_and_unverified_claims() {
        use penumbra_pq_pool::ExternalValueFlow;
        // Normal transfer / empty flows allowed.
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![])).is_ok());
        // Outbound burn allowed.
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![ExternalValueFlow::FrostBridgeBurn {
            chain_tag: "base-sepolia".into(),
            asset_id: [1u8; 32],
            amount: 100,
            destination_addr_hash: [2u8; 32],
        }]))
        .is_ok());
        // DexPositionWithdraw passes static check (verified against closed_dex_reserves in driver).
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![
            ExternalValueFlow::DexPositionWithdraw {
                position_id: [3u8; 32],
                closed_lpnft_id: [4u8; 32],
                withdrawn_lpnft_id: [5u8; 32],
                asset_1: [1u8; 32],
                asset_2: [2u8; 32],
                r1: 10,
                r2: 20,
            }
        ]))
        .is_ok());
        // Privileged mints & unverified claims MUST be rejected.
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![ExternalValueFlow::FrostBridgeMint {
            chain_tag: "base-sepolia".into(),
            asset_id: [1u8; 32],
            amount: 999,
            source_txid: [9u8; 32],
        }]))
        .is_err());
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![ExternalValueFlow::IbcV2EvmMint {
            evm_chain_id: 84532,
            token_contract: [0u8; 20],
            packet_seq: 1,
            asset_id: [1u8; 32],
            amount: 999,
            evm_state_proof_hash: [0u8; 32],
        }]))
        .is_err());
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![ExternalValueFlow::DexSwapClaim {
            swap_commitment: [8u8; 32],
            asset_1: [1u8; 32],
            asset_2: [2u8; 32],
            lambda_1_i: 100,
            lambda_2_i: 0,
        }]))
        .is_err());
        assert!(check_public_submit_tx_flows(&dummy_tx(vec![
            ExternalValueFlow::DutchAuctionWithdraw {
                auction_id: [7u8; 32],
                auction_nft_id: [6u8; 32],
                output_asset: [1u8; 32],
                output_amount: 50,
                refunded_input_asset: [2u8; 32],
                refunded_input_amount: 0,
            }
        ]))
        .is_err());
    }
}
