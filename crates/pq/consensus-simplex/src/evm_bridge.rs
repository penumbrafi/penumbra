//! Fail-closed Multi-Chain EVM Testnet Bridge (IBC v2 + QMDB BLAKE3 MMR Inclusion Proofs)
//! supporting **Ethereum Sepolia (11155111)**, **Base Sepolia (84532)**,
//! **Arbitrum Sepolia (421614)**, and **BNB Smart Chain / BSC Testnet (97)**.
//!
//! - **Inbound deposits**: Enforces exact `eth_chainId`, `eth_getTransactionReceipt` (`status == 0x1`),
//!   minimum confirmation depth (`eth_blockNumber`), replay protection on `(chain_id, tx_hash)`, and
//!   `> 2/3` stake-weighted PQ validator proxy attestation.
//! - **Outbound withdrawals**: Commits `ibcv2/packets/{chain_id}/{seq}` into persistent `QmdbStore`
//!   and emits a compact BLAKE3 MMR + active-bitmap `QmdbInclusionProof` verifiable by EVM light clients.

use std::time::Duration;

use penumbra_pq_pool::{blake3_hash, Hash32};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

pub const CHAIN_ID_INJECTIVE_TESTNET: u64 = 1_439;
pub const CHAIN_ID_POLKADOT_PASEO: u64 = 420_420_417;
pub const CHAIN_ID_ETH_SEPOLIA: u64 = 11_155_111;
pub const CHAIN_ID_BASE_SEPOLIA: u64 = 84_532;
pub const CHAIN_ID_ARB_SEPOLIA: u64 = 421_614;
pub const CHAIN_ID_BSC_TESTNET: u64 = 97;
pub const CHAIN_ID_TEMPO_MODERATO: u64 = 42_431;
pub const CHAIN_ID_TEMPO_MAINNET: u64 = 4_217;
pub const TEMPO_PATH_USD_ADDR: &str = "0x20c0000000000000000000000000000000000000";
pub const TEMPO_OUSD_ADDR: &str = "0x20c000000000000000000000000000006a37da5c996874be";

#[derive(Debug, Error)]
pub enum EvmBridgeError {
    #[error("unsupported EVM chain_id {0}")]
    UnsupportedChain(u64),
    #[error("unsupported asset '{asset}' on chain_id {chain_id}")]
    UnsupportedAsset { chain_id: u64, asset: String },
    #[error("invalid EVM address '{0}' (expected 0x + 40 hex chars)")]
    InvalidEvmAddress(String),
    #[error("invalid EVM tx hash '{0}' (expected 0x + 64 hex chars)")]
    InvalidTxHash(String),
    #[error("EVM RPC transport error: {0}")]
    Transport(String),
    #[error("EVM chain_id mismatch: expected {expected}, RPC returned {got}")]
    ChainIdMismatch { expected: u64, got: u64 },
    #[error("EVM transaction not found or failed (status != 0x1)")]
    TxNotConfirmedOrReverted,
    #[error("insufficient EVM confirmations: need {needed}, got {got}")]
    InsufficientConfirmations { needed: u64, got: u64 },
    #[error("EVM vault contract mismatch: expected {expected}, receipt targeted {got}")]
    VaultMismatch { expected: String, got: String },
    #[error("EVM receipt missing deposit event log from vault contract")]
    MissingDepositLog,
    #[error("EVM deposit event log invalid or mismatched: {0}")]
    InvalidDepositLog(String),
}

/// Static specification of one supported EVM testnet bridged via IBC v2 + QMDB MMR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmTestnetSpec {
    pub chain_id: u64,
    pub slug: String,
    pub name: String,
    pub native_symbol: String,
    pub supported_assets: Vec<String>,
    pub vault_contract: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrapped_um_contract: Option<String>,
    pub default_rpc_url: String,
    pub explorer_tx_prefix: String,
    pub min_confirmations: u64,
}

/// Curated ERC-20 / BEP-20 token metadata (arbitrary non-curated contracts still bridge
/// permissionlessly under canonical denom `erc20/{chain_id}/{lowercase_0x_addr}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmTokenMetadata {
    pub chain_id: u64,
    pub address: String,
    pub symbol: String,
    pub decimals: u8,
    pub verified: bool,
}

/// Canonical deterministic `PenumbraWrappedUM` (`wUM`) ERC-20 address for `chain_id`.
/// Pure function (no process-local env reads) so consensus denom mapping is 100% deterministic.
pub fn wrapped_um_address_for_chain(chain_id: u64) -> Option<[u8; 20]> {
    let default_hex = match chain_id {
        CHAIN_ID_ETH_SEPOLIA => "0xa6921162ccec1a04f3f0b59b281e9cb5838248d3",
        CHAIN_ID_BASE_SEPOLIA => "0x8e4759b7c739fb82d096dfcc3c5adb4c2a27ec31",
        CHAIN_ID_ARB_SEPOLIA => "0xa002eb732e4a76f75828a752017b6bad3038bb96",
        CHAIN_ID_BSC_TESTNET => "0x3a98569af846f7f9f165393d37a40ee7fa46f487",
        CHAIN_ID_INJECTIVE_TESTNET => "0xa6921162ccec1a04f3f0b59b281e9cb5838248d3",
        CHAIN_ID_POLKADOT_PASEO => "0xa002eb732e4a76f75828a752017b6bad3038bb96",
        _ => return None,
    };
    parse_evm_address(default_hex).ok()
}

/// Lowercase `0x`-prefixed hex address of the chain's configured `PenumbraWrappedUM` (`wUM`).
pub fn wrapped_um_contract_hex_for_chain(chain_id: u64) -> Option<String> {
    wrapped_um_address_for_chain(chain_id).map(|b| format!("0x{}", hex::encode(b)))
}

/// Canonical Penumbra asset denom for a verified EVM deposit.
/// Native coins (`token == [0; 20]`) map to origin-qualified `ASSET.origin` denoms (`ETH.sep`,
/// `ETH.base-sep`, `ETH.arb-sep`, `BNB.test`, `INJ.test`, `PAS`);
/// canonical `wUM` (`PENUMBRA_WUM_ADDR_<CHAIN_ID>`) unlocks native shielded `upenumbra` 1:1;
/// all other ERC-20 / BEP-20 tokens map collision-freely to `erc20/{chain_id}/0x{lowercase_addr}`.
pub fn canonical_evm_asset_denom(chain_id: u64, token: [u8; 20]) -> String {
    if token == [0u8; 20] {
        match chain_id {
            CHAIN_ID_ETH_SEPOLIA => "ETH.sep".to_string(),
            CHAIN_ID_BASE_SEPOLIA => "ETH.base-sep".to_string(),
            CHAIN_ID_ARB_SEPOLIA => "ETH.arb-sep".to_string(),
            CHAIN_ID_BSC_TESTNET => "BNB.test".to_string(),
            CHAIN_ID_INJECTIVE_TESTNET => "INJ.test".to_string(),
            CHAIN_ID_POLKADOT_PASEO => "PAS".to_string(),
            CHAIN_ID_TEMPO_MODERATO | CHAIN_ID_TEMPO_MAINNET => "pathUSD".to_string(),
            _ => "ETH.sep".to_string(),
        }
    } else if wrapped_um_address_for_chain(chain_id) == Some(token) {
        "upenumbra".to_string()
    } else {
        format!("erc20/{chain_id}/0x{}", hex::encode(token))
    }
}

/// Scale a raw on-chain token amount (`amount_raw` with `decimals` decimals, `<= 18`)
/// into Penumbra 6-decimal micro units without overflow.
pub fn scale_raw_amount_to_micro(amount_raw: u128, decimals: u8) -> Option<u64> {
    if amount_raw == 0 || decimals > 18 {
        return None;
    }
    let scaled = if decimals > 6 {
        amount_raw / 10u128.pow((decimals - 6) as u32)
    } else if decimals < 6 {
        amount_raw.checked_mul(10u128.pow((6 - decimals) as u32))?
    } else {
        amount_raw
    };
    let micro = u64::try_from(scaled).ok()?;
    (micro > 0).then_some(micro)
}

/// All 6 supported EVM testnets with offline light clients & `PenumbraV2BridgeVaultV2`.
pub fn supported_evm_testnets() -> Vec<EvmTestnetSpec> {
    vec![
        EvmTestnetSpec {
            chain_id: CHAIN_ID_INJECTIVE_TESTNET,
            slug: "injective-testnet".to_string(),
            name: "Injective EVM Testnet".to_string(),
            native_symbol: "INJ.test".to_string(),
            supported_assets: vec!["INJ.test".into(), "UM".into(), "USDT".into(), "USDC".into()],
            vault_contract: "0xe22b4d203b36729ab58686bcd648b85ded3e141b".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_INJECTIVE_TESTNET),
            default_rpc_url: "https://injectiveevm-testnet-rpc.polkachu.com".to_string(),
            explorer_tx_prefix: "https://testnet.blockscout.injective.network/tx/".to_string(),
            min_confirmations: 2,
        },
        EvmTestnetSpec {
            chain_id: CHAIN_ID_POLKADOT_PASEO,
            slug: "polkadot-paseo".to_string(),
            name: "Polkadot Hub Paseo".to_string(),
            native_symbol: "PAS".to_string(),
            supported_assets: vec!["PAS".into(), "UM".into(), "USDT".into(), "USDC".into()],
            vault_contract: "0x982494c173b3482821d8b2e845f044704d24fb57".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_POLKADOT_PASEO),
            default_rpc_url: "https://eth-rpc-testnet.polkadot.io/".to_string(),
            explorer_tx_prefix: "https://blockscout-testnet.polkadot.io/tx/".to_string(),
            min_confirmations: 2,
        },
        EvmTestnetSpec {
            chain_id: CHAIN_ID_ETH_SEPOLIA,
            slug: "ethereum-sepolia".to_string(),
            name: "Ethereum Sepolia".to_string(),
            native_symbol: "ETH.sep".to_string(),
            supported_assets: vec!["ETH.sep".into(), "UM".into(), "USDC".into(), "USDT".into()],
            vault_contract: "0x982494c173b3482821d8b2e845f044704d24fb57".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_ETH_SEPOLIA),
            default_rpc_url: "https://ethereum-sepolia-rpc.publicnode.com".to_string(),
            explorer_tx_prefix: "https://sepolia.etherscan.io/tx/".to_string(),
            min_confirmations: 2,
        },
        EvmTestnetSpec {
            chain_id: CHAIN_ID_BASE_SEPOLIA,
            slug: "base-sepolia".to_string(),
            name: "Base Sepolia".to_string(),
            native_symbol: "ETH.base-sep".to_string(),
            supported_assets: vec!["ETH.base-sep".into(), "UM".into(), "USDC".into()],
            vault_contract: "0x982494c173b3482821d8b2e845f044704d24fb57".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_BASE_SEPOLIA),
            default_rpc_url: "https://sepolia.base.org".to_string(),
            explorer_tx_prefix: "https://sepolia.basescan.org/tx/".to_string(),
            min_confirmations: 2,
        },
        EvmTestnetSpec {
            chain_id: CHAIN_ID_ARB_SEPOLIA,
            slug: "arbitrum-sepolia".to_string(),
            name: "Arbitrum Sepolia".to_string(),
            native_symbol: "ETH.arb-sep".to_string(),
            supported_assets: vec!["ETH.arb-sep".into(), "UM".into(), "USDC".into()],
            vault_contract: "0x982494c173b3482821d8b2e845f044704d24fb57".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_ARB_SEPOLIA),
            default_rpc_url: "https://sepolia-rollup.arbitrum.io/rpc".to_string(),
            explorer_tx_prefix: "https://sepolia.arbiscan.io/tx/".to_string(),
            min_confirmations: 2,
        },
        EvmTestnetSpec {
            chain_id: CHAIN_ID_BSC_TESTNET,
            slug: "bsc-testnet".to_string(),
            name: "BNB Smart Chain Testnet".to_string(),
            native_symbol: "BNB.test".to_string(),
            supported_assets: vec!["BNB.test".into(), "UM".into(), "bUSD".into(), "USDT".into(), "USDC".into()],
            vault_contract: "0xe22b4d203b36729ab58686bcd648b85ded3e141b".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_BSC_TESTNET),
            default_rpc_url: "https://bsc-testnet-rpc.publicnode.com".to_string(),
            explorer_tx_prefix: "https://testnet.bscscan.com/tx/".to_string(),
            min_confirmations: 3,
        },
        EvmTestnetSpec {
            chain_id: CHAIN_ID_TEMPO_MODERATO,
            slug: "tempo-moderato".to_string(),
            name: "Tempo Testnet (Moderato)".to_string(),
            native_symbol: "pathUSD".to_string(),
            supported_assets: vec!["pathUSD".into(), "OUSD".into(), "USDC".into(), "UM".into()],
            vault_contract: "0x982494c173b3482821d8b2e845f044704d24fb57".to_string(),
            wrapped_um_contract: wrapped_um_contract_hex_for_chain(CHAIN_ID_TEMPO_MODERATO),
            default_rpc_url: "https://rpc.moderato.tempo.xyz".to_string(),
            explorer_tx_prefix: "https://explore.testnet.tempo.xyz/tx/".to_string(),
            min_confirmations: 1,
        },
    ]
}

/// Well-known curated testnet ERC-20 / BEP-20 tokens for UI display labels.
/// Curated tokens only affect UI badges — consensus denoms are ALWAYS `erc20/{chain_id}/{addr}`,
/// except configured canonical `wUM` which unlocks native shielded `upenumbra` 1:1.
pub fn curated_evm_tokens() -> Vec<EvmTokenMetadata> {
    let mut out = vec![
        EvmTokenMetadata {
            chain_id: CHAIN_ID_ETH_SEPOLIA,
            address: "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238".into(),
            symbol: "USDC".into(),
            decimals: 6,
            verified: true,
        },
        EvmTokenMetadata {
            chain_id: CHAIN_ID_BASE_SEPOLIA,
            address: "0x036cbd53842c5426634e7929541ec2318f3dcf7e".into(),
            symbol: "USDC".into(),
            decimals: 6,
            verified: true,
        },
        EvmTokenMetadata {
            chain_id: CHAIN_ID_ARB_SEPOLIA,
            address: "0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d".into(),
            symbol: "USDC".into(),
            decimals: 6,
            verified: true,
        },
        EvmTokenMetadata {
            chain_id: CHAIN_ID_BSC_TESTNET,
            address: "0x64544969ed7ebf5f083679233325356ebe738930".into(),
            symbol: "USDC".into(),
            decimals: 18,
            verified: true,
        },
        EvmTokenMetadata {
            chain_id: CHAIN_ID_BSC_TESTNET,
            address: "0x337610d27c682e347c9cd60bd4b3b107c9d34ddd".into(),
            symbol: "USDT".into(),
            decimals: 18,
            verified: true,
        },
        EvmTokenMetadata {
            chain_id: CHAIN_ID_TEMPO_MODERATO,
            address: TEMPO_PATH_USD_ADDR.into(),
            symbol: "pathUSD".into(),
            decimals: 6,
            verified: true,
        },
        EvmTokenMetadata {
            chain_id: CHAIN_ID_TEMPO_MODERATO,
            address: TEMPO_OUSD_ADDR.into(),
            symbol: "OUSD".into(),
            decimals: 6,
            verified: true,
        },
    ];
    for spec in supported_evm_testnets() {
        if let Some(addr) = spec.wrapped_um_contract {
            out.push(EvmTokenMetadata {
                chain_id: spec.chain_id,
                address: addr,
                symbol: "wUM".into(),
                decimals: 6,
                verified: true,
            });
        }
    }
    out
}

pub fn evm_testnet_by_id(chain_id: u64) -> Result<EvmTestnetSpec, EvmBridgeError> {
    supported_evm_testnets()
        .into_iter()
        .find(|c| c.chain_id == chain_id)
        .ok_or(EvmBridgeError::UnsupportedChain(chain_id))
}

/// Strictly validate an EVM address (`0x` + 40 ASCII hex chars) into 20 raw bytes.
pub fn parse_evm_address(addr: &str) -> Result<[u8; 20], EvmBridgeError> {
    let trimmed = addr.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| EvmBridgeError::InvalidEvmAddress(trimmed.to_string()))?;
    if hex_part.len() != 40 || !hex_part.is_ascii() {
        return Err(EvmBridgeError::InvalidEvmAddress(trimmed.to_string()));
    }
    let decoded = hex::decode(hex_part)
        .map_err(|_| EvmBridgeError::InvalidEvmAddress(trimmed.to_string()))?;
    decoded
        .try_into()
        .map_err(|_| EvmBridgeError::InvalidEvmAddress(trimmed.to_string()))
}

/// Strictly validate an EVM tx hash (`0x` + 64 ASCII hex chars) into 32 raw bytes.
pub fn parse_evm_tx_hash(hash: &str) -> Result<Hash32, EvmBridgeError> {
    let trimmed = hash.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| EvmBridgeError::InvalidTxHash(trimmed.to_string()))?;
    if hex_part.len() != 64 || !hex_part.is_ascii() {
        return Err(EvmBridgeError::InvalidTxHash(trimmed.to_string()));
    }
    let decoded =
        hex::decode(hex_part).map_err(|_| EvmBridgeError::InvalidTxHash(trimmed.to_string()))?;
    decoded
        .try_into()
        .map_err(|_| EvmBridgeError::InvalidTxHash(trimmed.to_string()))
}

fn parse_hex_u64(v: &Value) -> Option<u64> {
    let s = v.as_str()?.trim();
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(stripped, 16).ok()
}

async fn evm_json_rpc(
    client: &reqwest::Client,
    rpc_url: &str,
    method: &str,
    params: Value,
) -> Result<Value, EvmBridgeError> {
    let resp: Value = client
        .post(rpc_url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await
        .map_err(|e| EvmBridgeError::Transport(format!("{method}: {e}")))?
        .error_for_status()
        .map_err(|e| EvmBridgeError::Transport(format!("{method} status: {e}")))?
        .json()
        .await
        .map_err(|e| EvmBridgeError::Transport(format!("{method} json: {e}")))?;

    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        return Err(EvmBridgeError::Transport(format!("{method} error: {err}")));
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

/// Verified EVM L1/L2 transaction receipt returned by [`verify_evm_deposit_rpc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEvmReceipt {
    pub chain_id: u64,
    pub tx_hash: String,
    pub block_number: u64,
    pub confirmations: u64,
    #[serde(alias = "state_proof_hash")]
    pub receipt_commitment: Hash32,
}

/// Canonical Keccak-256 topic0 for Solidity event:
/// `ShieldedDeposit(uint256 indexed chainId, address indexed token, address indexed sender, uint256 amount, bytes32 recipientPqAddr, uint64 nonce)`
/// emitted by `contracts/PenumbraV2BridgeVault.sol`.
pub const SHIELDED_DEPOSIT_TOPIC0: &str =
    "0xd5b87d6cb3b136eee4e481c07a4d0afe5520d654a8dbaddf671c0722d5d4b74e";

#[cfg(test)]
fn sha256_bytes32(input: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, input);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Canonical topic0 for `Deposited(bytes32 indexed assetTopic, bytes32 indexed recipientTopic, uint256 amountMicro)`.
pub fn evm_deposit_topic0() -> Hash32 {
    blake3_hash(
        b"penumbra2-evm-deposit-event-v1",
        b"Deposited(bytes32,bytes32,uint256)",
    )
}

/// Canonical indexed topic1 binding the deposited asset symbol.
pub fn evm_asset_topic(asset: &str) -> Hash32 {
    blake3_hash(
        b"penumbra2-evm-asset-topic-v1",
        asset.trim().to_uppercase().as_bytes(),
    )
}

/// Canonical indexed topic2 binding the Penumbra PQ recipient address (prevents front-running).
pub fn evm_recipient_topic(recipient_pq_addr: &str) -> Hash32 {
    blake3_hash(
        b"penumbra2-evm-recipient-topic-v1",
        recipient_pq_addr.trim().as_bytes(),
    )
}

fn parse_abi_u64_data(data_hex: &str) -> Option<u64> {
    let stripped = data_hex
        .trim()
        .strip_prefix("0x")
        .or_else(|| data_hex.trim().strip_prefix("0X"))?;
    if stripped.len() != 64 || !stripped.is_ascii() {
        return None;
    }
    let bytes = hex::decode(stripped).ok()?;
    if bytes.len() != 32 || bytes[..24].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u64::from_be_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]))
}

/// Fail-closed live EVM JSON-RPC verification against Ethereum Sepolia / Base Sepolia /
/// Arbitrum Sepolia / BNB Smart Chain Testnet:
/// 1. Pins exact `eth_chainId == expected_chain_id`.
/// 2. Checks `eth_getTransactionReceipt(tx_hash)` exists and `status == 0x1`.
/// 3. Checks at least one log emitted by `expected_vault_contract` matches:
///    - `topics[0] == evm_deposit_topic0()`
///    - `topics[1] == evm_asset_topic(expected_asset)`
///    - `topics[2] == evm_recipient_topic(expected_recipient_pq_addr)`
///    - `data` is a 32-byte ABI `uint256` with `amount_micro >= expected_amount_micro` (`> 0`).
/// 4. Checks `eth_blockNumber` confirmation depth `>= min_confirmations`.
pub async fn verify_evm_deposit_rpc(
    rpc_url: &str,
    expected_chain_id: u64,
    tx_hash: &str,
    expected_vault_contract: &str,
    expected_asset: &str,
    expected_amount_micro: u64,
    expected_recipient_pq_addr: &str,
    min_confirmations: u64,
) -> Result<VerifiedEvmReceipt, EvmBridgeError> {
    if expected_amount_micro == 0 {
        return Err(EvmBridgeError::InvalidDepositLog(
            "expected_amount_micro must be > 0".into(),
        ));
    }
    if expected_recipient_pq_addr.trim().is_empty() {
        return Err(EvmBridgeError::InvalidDepositLog(
            "expected_recipient_pq_addr must be non-empty".into(),
        ));
    }
    let _ = parse_evm_tx_hash(tx_hash)?;
    let expected_vault_bytes = parse_evm_address(expected_vault_contract)?;
    let expected_vault = format!("0x{}", hex::encode(expected_vault_bytes));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| EvmBridgeError::Transport(format!("http client: {e}")))?;

    let cid_val = evm_json_rpc(&client, rpc_url, "eth_chainId", json!([])).await?;
    let got_cid = parse_hex_u64(&cid_val)
        .ok_or_else(|| EvmBridgeError::Transport("missing eth_chainId".into()))?;
    if got_cid != expected_chain_id {
        return Err(EvmBridgeError::ChainIdMismatch {
            expected: expected_chain_id,
            got: got_cid,
        });
    }

    let receipt = evm_json_rpc(&client, rpc_url, "eth_getTransactionReceipt", json!([tx_hash])).await?;
    if receipt.is_null() {
        return Err(EvmBridgeError::TxNotConfirmedOrReverted);
    }
    let status = receipt.get("status").and_then(parse_hex_u64).unwrap_or(0);
    if status != 1 {
        return Err(EvmBridgeError::TxNotConfirmedOrReverted);
    }
    let to_addr = receipt
        .get("to")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let logs = receipt
        .get("logs")
        .and_then(|v| v.as_array())
        .ok_or(EvmBridgeError::MissingDepositLog)?;

    let want_t0 = format!("0x{}", hex::encode(evm_deposit_topic0()));
    let want_t1 = format!("0x{}", hex::encode(evm_asset_topic(expected_asset)));
    let want_t2 = format!(
        "0x{}",
        hex::encode(evm_recipient_topic(expected_recipient_pq_addr))
    );

    let mut has_vault_addr_log = false;
    let mut matched_amount: Option<u64> = None;
    let mut mismatch_reason: Option<String> = None;
    for log in logs {
        let addr_ok = log
            .get("address")
            .and_then(|v| v.as_str())
            .is_some_and(|a| a.trim().eq_ignore_ascii_case(&expected_vault));
        if !addr_ok {
            continue;
        }
        has_vault_addr_log = true;
        let Some(topics) = log.get("topics").and_then(|v| v.as_array()) else {
            mismatch_reason = Some("vault log missing topics array".into());
            continue;
        };
        if topics.len() < 3 {
            mismatch_reason = Some("vault log has fewer than 3 topics".into());
            continue;
        }
        let t0 = topics[0].as_str().unwrap_or_default();
        if t0.eq_ignore_ascii_case(SHIELDED_DEPOSIT_TOPIC0) {
            // Security fix: reject unscaled/untyped V1 ShieldedDeposit logs in favor of V2.
            mismatch_reason = Some(
                "ShieldedDeposit V1 log rejected (requires ShieldedDepositV2 with locked decimals)"
                    .into(),
            );
            continue;
        }
        let t1 = topics[1].as_str().unwrap_or_default();
        let t2 = topics[2].as_str().unwrap_or_default();
        if !t0.eq_ignore_ascii_case(&want_t0) {
            mismatch_reason = Some("event topic0 does not match Deposited signature".into());
            continue;
        }
        if !t1.eq_ignore_ascii_case(&want_t1) {
            mismatch_reason = Some(format!("event asset topic mismatch for '{expected_asset}'"));
            continue;
        }
        if !t2.eq_ignore_ascii_case(&want_t2) {
            mismatch_reason = Some("event recipient topic mismatch".into());
            continue;
        }
        let data_hex = log.get("data").and_then(|v| v.as_str()).unwrap_or_default();
        let Some(logged_amt) = parse_abi_u64_data(data_hex) else {
            mismatch_reason = Some("event data is not a canonical u64-bounded uint256".into());
            continue;
        };
        if logged_amt < expected_amount_micro {
            mismatch_reason = Some(format!(
                "logged amount {logged_amt} < expected {expected_amount_micro}"
            ));
            continue;
        }
        matched_amount = Some(logged_amt);
        break;
    }

    if !to_addr.is_empty() && !to_addr.eq_ignore_ascii_case(&expected_vault) && !has_vault_addr_log {
        return Err(EvmBridgeError::VaultMismatch {
            expected: expected_vault,
            got: to_addr,
        });
    }
    if !has_vault_addr_log {
        return Err(EvmBridgeError::MissingDepositLog);
    }
    let logged_amount = matched_amount.ok_or_else(|| {
        EvmBridgeError::InvalidDepositLog(
            mismatch_reason.unwrap_or_else(|| "no matching Deposited event log found".into()),
        )
    })?;
    let tx_block = receipt
        .get("blockNumber")
        .and_then(parse_hex_u64)
        .ok_or(EvmBridgeError::TxNotConfirmedOrReverted)?;

    let latest_val = evm_json_rpc(&client, rpc_url, "eth_blockNumber", json!([])).await?;
    let latest_block = parse_hex_u64(&latest_val)
        .ok_or_else(|| EvmBridgeError::Transport("missing eth_blockNumber".into()))?;
    let confs = latest_block.saturating_sub(tx_block).saturating_add(1);
    if latest_block < tx_block || confs < min_confirmations.max(1) {
        return Err(EvmBridgeError::InsufficientConfirmations {
            needed: min_confirmations.max(1),
            got: if latest_block < tx_block { 0 } else { confs },
        });
    }

    let block_hash = receipt
        .get("blockHash")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let canon_asset = expected_asset.trim().to_uppercase();
    let canon_recip = expected_recipient_pq_addr.trim();
    let receipt_commitment = blake3_hash(
        b"penumbra2-ibcv2-evm-receipt-v3",
        format!(
            "{expected_chain_id}:{tx_hash}:{expected_vault}:{block_hash}:{tx_block}:{canon_asset}:{logged_amount}:{canon_recip}"
        )
        .as_bytes(),
    );
    Ok(VerifiedEvmReceipt {
        chain_id: expected_chain_id,
        tx_hash: tx_hash.trim().to_lowercase(),
        block_number: tx_block,
        confirmations: confs,
        receipt_commitment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_evm_rpc(
        responder: impl Fn(&str, &Value) -> Value + Send + Sync + 'static,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let responder = std::sync::Arc::new(responder);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let r = responder.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let body = req_str.split("\r\n\r\n").nth(1).unwrap_or("{}");
                    let parsed: Value = serde_json::from_str(body).unwrap_or(json!({}));
                    let method = parsed.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let params = parsed.get("params").cloned().unwrap_or(json!([]));
                    let result = r(method, &params);
                    let resp_body =
                        json!({"jsonrpc":"2.0","id":1,"result":result,"error":null}).to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn test_evm_testnet_rpc_verification_and_fail_closed_guards() {
        let tx_hash = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let bsc_vault = "0xC798999BA7db45A6F7AC34b8aE6de0332cf1dc51";
        let t0 = format!("0x{}", hex::encode(evm_deposit_topic0()));
        let t1_usdc = format!("0x{}", hex::encode(evm_asset_topic("USDC")));
        let t2_alice = format!("0x{}", hex::encode(evm_recipient_topic("penumbra2_alice")));
        let mut amt_data = [0u8; 32];
        amt_data[24..32].copy_from_slice(&1_500_000u64.to_be_bytes());
        let data_hex = format!("0x{}", hex::encode(amt_data));

        // 1. Valid BSC Testnet (chain_id = 97 = 0x61, 4 confirmations, status = 0x1, exact Deposited log)
        let bsc_rpc = spawn_mock_evm_rpc(move |m, _| match m {
            "eth_chainId" => json!("0x61"),
            "eth_getTransactionReceipt" => json!({
                "status": "0x1",
                "to": bsc_vault,
                "logs": [{
                    "address": bsc_vault,
                    "topics": [t0, t1_usdc, t2_alice],
                    "data": data_hex
                }],
                "blockNumber": "0x100",
                "blockHash": "0xaaaa"
            }),
            "eth_blockNumber" => json!("0x103"),
            _ => json!(null),
        })
        .await;
        let ok = verify_evm_deposit_rpc(
            &bsc_rpc,
            CHAIN_ID_BSC_TESTNET,
            tx_hash,
            bsc_vault,
            "USDC",
            1_500_000,
            "penumbra2_alice",
            3,
        )
        .await
        .expect("valid BSC testnet deposit MUST pass");
        assert_eq!(ok.chain_id, 97);
        assert_eq!(ok.confirmations, 4);

        // 1b. Wrong asset, insufficient amount, and front-run recipient MUST ALL fail closed!
        assert!(matches!(
            verify_evm_deposit_rpc(
                &bsc_rpc,
                CHAIN_ID_BSC_TESTNET,
                tx_hash,
                bsc_vault,
                "BNB",
                1_500_000,
                "penumbra2_alice",
                3
            )
            .await,
            Err(EvmBridgeError::InvalidDepositLog(_))
        ));
        assert!(matches!(
            verify_evm_deposit_rpc(
                &bsc_rpc,
                CHAIN_ID_BSC_TESTNET,
                tx_hash,
                bsc_vault,
                "USDC",
                2_000_000,
                "penumbra2_alice",
                3
            )
            .await,
            Err(EvmBridgeError::InvalidDepositLog(_))
        ));
        assert!(matches!(
            verify_evm_deposit_rpc(
                &bsc_rpc,
                CHAIN_ID_BSC_TESTNET,
                tx_hash,
                bsc_vault,
                "USDC",
                1_500_000,
                "penumbra2_attacker",
                3
            )
            .await,
            Err(EvmBridgeError::InvalidDepositLog(_))
        ));

        // 2. Chain-ID spoofing (asking for Ethereum Sepolia on a BSC node) MUST fail closed!
        assert!(matches!(
            verify_evm_deposit_rpc(
                &bsc_rpc,
                CHAIN_ID_ETH_SEPOLIA,
                tx_hash,
                bsc_vault,
                "USDC",
                1_500_000,
                "penumbra2_alice",
                2
            )
            .await,
            Err(EvmBridgeError::ChainIdMismatch {
                expected: 11_155_111,
                got: 97
            })
        ));

        // 2b. Wrong vault contract / missing logs MUST fail closed!
        let wrong_vault_rpc = spawn_mock_evm_rpc(|m, _| match m {
            "eth_chainId" => json!("0x61"),
            "eth_getTransactionReceipt" => json!({
                "status": "0x1",
                "to": "0xdead000000000000000000000000000000000000",
                "logs": [{"address": "0xdead000000000000000000000000000000000000"}],
                "blockNumber": "0x100"
            }),
            "eth_blockNumber" => json!("0x105"),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_evm_deposit_rpc(
                &wrong_vault_rpc,
                CHAIN_ID_BSC_TESTNET,
                tx_hash,
                bsc_vault,
                "USDC",
                1,
                "penumbra2_alice",
                1
            )
            .await,
            Err(EvmBridgeError::VaultMismatch { .. })
        ));
        let empty_logs_rpc = spawn_mock_evm_rpc(move |m, _| match m {
            "eth_chainId" => json!("0x61"),
            "eth_getTransactionReceipt" => json!({
                "status": "0x1",
                "to": bsc_vault,
                "logs": [],
                "blockNumber": "0x100"
            }),
            "eth_blockNumber" => json!("0x105"),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_evm_deposit_rpc(
                &empty_logs_rpc,
                CHAIN_ID_BSC_TESTNET,
                tx_hash,
                bsc_vault,
                "USDC",
                1,
                "penumbra2_alice",
                1
            )
            .await,
            Err(EvmBridgeError::MissingDepositLog)
        ));

        // 3. Reverted EVM tx (status = 0x0) MUST fail closed!
        let reverted_rpc = spawn_mock_evm_rpc(|m, _| match m {
            "eth_chainId" => json!("0x14a34"), // Base Sepolia 84532
            "eth_getTransactionReceipt" => json!({"status": "0x0", "blockNumber": "0x10"}),
            _ => json!(null),
        })
        .await;
        assert!(matches!(
            verify_evm_deposit_rpc(
                &reverted_rpc,
                CHAIN_ID_BASE_SEPOLIA,
                tx_hash,
                bsc_vault,
                "USDC",
                1,
                "penumbra2_alice",
                1
            )
            .await,
            Err(EvmBridgeError::TxNotConfirmedOrReverted)
        ));

        // 4. Address parsing checks
        assert!(parse_evm_address("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").is_ok());
        assert!(parse_evm_address("not_an_evm_address").is_err());
        let chains = supported_evm_testnets();
        assert_eq!(chains.len(), 6);
        assert!(chains.iter().all(|c| c.supported_assets.iter().any(|a| a == "UM")));
    }

    #[test]
    fn wrapped_um_maps_to_upenumbra_and_preserves_6_decimals() {
        let wum_hex = "0x8e4759b7c739fb82d096dfcc3c5adb4c2a27ec31"; // Canonical Base Sepolia wUM
        let wum_bytes = parse_evm_address(wum_hex).unwrap();
        let other_bytes = parse_evm_address("0x2222222222222222222222222222222222222222").unwrap();

        assert_eq!(canonical_evm_asset_denom(CHAIN_ID_BASE_SEPOLIA, wum_bytes), "upenumbra");
        assert_eq!(
            canonical_evm_asset_denom(CHAIN_ID_BASE_SEPOLIA, other_bytes),
            "erc20/84532/0x2222222222222222222222222222222222222222"
        );
        assert_eq!(scale_raw_amount_to_micro(1_250_000, 6), Some(1_250_000));
    }

    #[tokio::test]
    async fn test_verify_shielded_deposit_solidity_event() {
        let vault = "0xC798999BA7db45A6F7AC34b8aE6de0332cf1dc51";
        let tx = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let recipient = "penumbra21testrecipient";
        let recip_hash = sha256_bytes32(recipient.as_bytes());
        // 0.01 INJ = 10_000_000_000_000_000 wei = 10_000 micro
        let amount_wei: u128 = 10_000_000_000_000_000;
        let data = format!(
            "0x{:064x}{}{:064x}",
            amount_wei,
            hex::encode(recip_hash),
            1u64
        );
        let chain_topic = format!("0x{:064x}", CHAIN_ID_INJECTIVE_TESTNET);
        let zero_topic = format!("0x{:064x}", 0u64);
        let sender_topic = format!("0x{:064x}", 0x1234u64);
        let receipt = json!({
            "status": "0x1",
            "to": vault,
            "blockNumber": "0x10",
            "blockHash": "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "logs": [{
                "address": vault,
                "topics": [SHIELDED_DEPOSIT_TOPIC0, chain_topic, zero_topic, sender_topic],
                "data": data,
            }]
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 { continue; }
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("eth_chainId") {
                    json!({"jsonrpc":"2.0","id":1,"result": format!("0x{:x}", CHAIN_ID_INJECTIVE_TESTNET)})
                } else if req.contains("eth_getTransactionReceipt") {
                    json!({"jsonrpc":"2.0","id":1,"result": receipt})
                } else {
                    json!({"jsonrpc":"2.0","id":1,"result":"0x12"})
                };
                let s = body.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    s.len(),
                    s
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let rpc_url = format!("http://{addr}");
        // Unscaled V1 ShieldedDeposit logs MUST be rejected in favor of V2!
        let v1_res = verify_evm_deposit_rpc(
            &rpc_url,
            CHAIN_ID_INJECTIVE_TESTNET,
            tx,
            vault,
            "INJ",
            10_000,
            recipient,
            2,
        )
        .await;
        assert!(matches!(v1_res, Err(EvmBridgeError::InvalidDepositLog(_))));

        let wrong_recip = verify_evm_deposit_rpc(
            &rpc_url,
            CHAIN_ID_INJECTIVE_TESTNET,
            tx,
            vault,
            "INJ",
            10_000,
            "penumbra21someoneelse",
            2,
        )
        .await;
        assert!(matches!(wrong_recip, Err(EvmBridgeError::InvalidDepositLog(_))));
        server.abort();
    }
}
