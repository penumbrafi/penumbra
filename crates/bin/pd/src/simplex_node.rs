//! Full Penumbra node (`penumbra_sdk_app::App` + full gRPC/gRPC-Web `:8080` + real `penumbra_sdk_dex`
//! + `penumbra-2` PQ shielded pool) driven directly by our 7-validator PQ Simplex BFT + ZODA DA
//! + 5-of-7 `frostito` custody engine — **ZERO Go CometBFT required**.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use crate::simplex_ibc::{SimplexSignedHeaderDto, SimplexTendermintBridge, ValidatorKeySpec};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use cnidarium::Storage;
use penumbra_consensus_simplex::{
    encode_block_da, reconstruct_and_verify, spawn_replicated_simplex_driver,
    validator_bonsai_pk_from_seed, verify_deposit_quorum_via_proxy, verify_epoch_announce,
    verify_finality_cert, verify_observer_block_qc, BatchFillReceipt, BatchOrder,
    BitcoinNestedEscrowRoom, BitcoinTaprootCommittee, ChainTapeEvent, ChannelSnapshot,
    CharterMode, ConsensusFaultEvidence, CurveType, CustodyChain, CustodyEpochInfo,
    DepositAttestation, DepositQuorumCert, DerivativeKind, DisputeClaim, DisputeVerdictCert,
    EscrowProxyRegistry, EscrowProxyScope, EscrowSecurityBudget,
    EscrowSlashFault, FrostCustodySignature, GovernanceAction, LaunchedToken, OnChainRegistry,
    OnChainRegistrySnapshot, OwnershipTierProof, ReplicatedP2pConfig, SimplexBlockHeader,
    SimplexFinalityCert, SimplexValidatorNode, StakeWeightedAllocation, TieredSyndicateChat,
    effective_max_block_pq_bytes, effective_max_block_pq_txs,
    TokenLaunchParams, TokenLaunchpad, TokenProposal, ValidatorIdentity, ZcashFrostCommittee,
    ZcashNestedEscrowRoom, ZodaConfig, ZodaEncodedBlock, EPOCH_UPPER_DEPTH, RESERVED_TICKERS,
    SEAT_ALICE, SEAT_BOB, BuyListingReceipt, CreateListingParams, EncryptedListing,
    EncryptedMarketplace, EscrowFloatMetrics, EscrowGovernanceConfig, JurorProfile,
    LendingMarginEngine, LqtSnapshot, MarginSnapshot, MarketOrder, PerpSnapshot,
    PqLiquidityTournamentEngine, RegisterGuildParams, ShieldedPerpEngine, SubcourtInfo,
    SyndicateGuild, VendorProfile, swap_asset_to_quote, R1_FEE_BPS, R1_JURORS, R2_FEE_BPS,
    R2_JURORS, R3_FEE_BPS, R3_JURORS, SETTLEMENT_FEE_BPS,
};
use penumbra_pq_pool::{
    asset_id_from_denom, blake3_hash, ExternalValueFlow, Hash32, PqNote, PqShieldedPool,
    PqSpendKey, PqTransaction, PqTransactionPlan, PqTxProver, SecurityProfile,
};
use penumbra_sdk_app::genesis::{AppState, Content as GenesisContent};
use penumbra_sdk_app::{app::App, SUBSTORE_PREFIXES};
use penumbra_sdk_asset::{asset::REGISTRY, Value as SdkValue};
use penumbra_sdk_dex::{
    lp::{position::Position, Reserves},
    DirectedTradingPair, TradingPair,
};
use penumbra_sdk_keys::Address as SdkAddress;
use penumbra_sdk_num::Amount;
use penumbra_sdk_proto::tendermint::p2p::DefaultNodeInfo;
use penumbra_sdk_proto::util::tendermint_proxy::v1::{
    tendermint_proxy_service_server::TendermintProxyService, AbciQueryRequest, AbciQueryResponse,
    BroadcastTxAsyncRequest, BroadcastTxAsyncResponse, BroadcastTxSyncRequest,
    BroadcastTxSyncResponse, GetBlockByHeightRequest, GetBlockByHeightResponse, GetStatusRequest,
    GetStatusResponse, GetTxRequest, GetTxResponse, SyncInfo,
};
use penumbra_sdk_sct::component::clock::EpochRead as _;
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, SeedableRng};
use sha2::{Digest, Sha256};
use tendermint::{
    abci::types::CommitInfo,
    account,
    block::{header::Version, Header},
    v0_37::abci::request,
    Hash, Time,
};
use tokio::sync::{mpsc, oneshot};
use tower_http::cors::CorsLayer;

use crate::pq::{
    PqMintedNoteDto, PqSignWithdrawalRequest, PqStatusResponse, PqSubmitTxRequest,
    PqSubmitTxResponse,
    PqWithdrawalDto,
};

const NOBLE_USDC_DENOM: &str = "transfer/channel-2/uusdc";

struct BlockRecord {
    height: u64,
    block_hash: [u8; 32],
    app_hash: [u8; 32],
    timestamp_ms: u64,
    txs: Vec<Vec<u8>>,
}

struct SharedProxyState {
    chain_id: String,
    latest_height: u64,
    blocks: BTreeMap<u64, BlockRecord>,
    tx_index: HashMap<[u8; 32], (u64, Vec<u8>)>,
}

/// In-process `TendermintProxyService` backed directly by our Simplex BFT engine (no CometBFT!).
#[derive(Clone)]
pub struct SimplexProxy {
    inner: Arc<RwLock<SharedProxyState>>,
    tx_submit: mpsc::UnboundedSender<(Vec<u8>, Option<oneshot::Sender<Result<(), String>>>)>,
}

#[tonic::async_trait]
impl TendermintProxyService for SimplexProxy {
    async fn get_tx(
        &self,
        req: tonic::Request<GetTxRequest>,
    ) -> std::result::Result<tonic::Response<GetTxResponse>, tonic::Status> {
        let hash = req.into_inner().hash;
        let arr: [u8; 32] = hash
            .as_slice()
            .try_into()
            .map_err(|_| tonic::Status::invalid_argument("tx hash must be 32 bytes"))?;
        let guard = self
            .inner
            .read()
            .map_err(|_| tonic::Status::internal("proxy lock poisoned"))?;
        let Some((height, tx_bytes)) = guard.tx_index.get(&arr) else {
            return Err(tonic::Status::not_found("transaction not found"));
        };
        Ok(tonic::Response::new(GetTxResponse {
            hash: arr.to_vec(),
            height: *height,
            index: 0,
            tx_result: None,
            tx: tx_bytes.clone(),
        }))
    }

    async fn broadcast_tx_async(
        &self,
        req: tonic::Request<BroadcastTxAsyncRequest>,
    ) -> std::result::Result<tonic::Response<BroadcastTxAsyncResponse>, tonic::Status> {
        let params = req.into_inner().params;
        let hash = Sha256::digest(&params).to_vec();
        self.tx_submit
            .send((params, None))
            .map_err(|_| tonic::Status::unavailable("simplex mempool closed"))?;
        Ok(tonic::Response::new(BroadcastTxAsyncResponse {
            code: 0,
            data: vec![],
            log: String::new(),
            hash,
        }))
    }

    async fn broadcast_tx_sync(
        &self,
        req: tonic::Request<BroadcastTxSyncRequest>,
    ) -> std::result::Result<tonic::Response<BroadcastTxSyncResponse>, tonic::Status> {
        let params = req.into_inner().params;
        let hash = Sha256::digest(&params).to_vec();
        let (tx, rx) = oneshot::channel();
        self.tx_submit
            .send((params, Some(tx)))
            .map_err(|_| tonic::Status::unavailable("simplex mempool closed"))?;
        match tokio::time::timeout(Duration::from_secs(15), rx).await {
            Ok(Ok(Ok(()))) => Ok(tonic::Response::new(BroadcastTxSyncResponse {
                code: 0,
                data: vec![],
                log: String::new(),
                hash,
            })),
            Ok(Ok(Err(e))) => Ok(tonic::Response::new(BroadcastTxSyncResponse {
                code: 1,
                data: vec![],
                log: e,
                hash,
            })),
            _ => Err(tonic::Status::deadline_exceeded(
                "timed out waiting for Simplex block inclusion",
            )),
        }
    }

    async fn get_status(
        &self,
        _req: tonic::Request<GetStatusRequest>,
    ) -> std::result::Result<tonic::Response<GetStatusResponse>, tonic::Status> {
        let guard = self
            .inner
            .read()
            .map_err(|_| tonic::Status::internal("proxy lock poisoned"))?;
        let (height, block_hash, app_hash, ts_ms) = guard
            .blocks
            .get(&guard.latest_height)
            .map(|b| (b.height, b.block_hash.to_vec(), b.app_hash.to_vec(), b.timestamp_ms))
            .unwrap_or((guard.latest_height, vec![0u8; 32], vec![0u8; 32], 0));
        let mut node_info = DefaultNodeInfo::default();
        node_info.network = guard.chain_id.clone();
        node_info.moniker = "pd-simplex-pq".to_string();

        Ok(tonic::Response::new(GetStatusResponse {
            node_info: Some(node_info),
            sync_info: Some(SyncInfo {
                latest_block_hash: block_hash,
                latest_app_hash: app_hash,
                latest_block_height: height,
                latest_block_time: Some(pbjson_types::Timestamp {
                    seconds: (ts_ms / 1000) as i64,
                    nanos: ((ts_ms % 1000) * 1_000_000) as i32,
                }),
                catching_up: false,
            }),
            validator_info: Some(Default::default()),
        }))
    }

    async fn abci_query(
        &self,
        _req: tonic::Request<AbciQueryRequest>,
    ) -> std::result::Result<tonic::Response<AbciQueryResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "abci_query not used by Simplex engine",
        ))
    }

    async fn get_block_by_height(
        &self,
        req: tonic::Request<GetBlockByHeightRequest>,
    ) -> std::result::Result<tonic::Response<GetBlockByHeightResponse>, tonic::Status> {
        let height = req.into_inner().height as u64;
        let guard = self
            .inner
            .read()
            .map_err(|_| tonic::Status::internal("proxy lock poisoned"))?;
        let Some(rec) = guard.blocks.get(&height) else {
            return Err(tonic::Status::not_found(format!(
                "block height {height} not found"
            )));
        };
        Ok(tonic::Response::new(GetBlockByHeightResponse {
            block_id: Some(penumbra_sdk_proto::tendermint::types::BlockId {
                hash: rec.block_hash.to_vec(),
                part_set_header: Some(penumbra_sdk_proto::tendermint::types::PartSetHeader {
                    total: 1,
                    hash: rec.block_hash.to_vec(),
                }),
            }),
            block: Some(penumbra_sdk_proto::tendermint::types::Block {
                header: Some(penumbra_sdk_proto::tendermint::types::Header {
                    chain_id: guard.chain_id.clone(),
                    height: rec.height as i64,
                    time: Some(pbjson_types::Timestamp {
                        seconds: (rec.timestamp_ms / 1000) as i64,
                        nanos: ((rec.timestamp_ms % 1000) * 1_000_000) as i32,
                    }),
                    app_hash: rec.app_hash.to_vec(),
                    ..Default::default()
                }),
                data: Some(penumbra_sdk_proto::tendermint::types::Data {
                    txs: rec.txs.clone(),
                }),
                evidence: None,
                last_commit: None,
            }),
        }))
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct EscrowValidatorDto {
    validator_index: usize,
    vault_id: String,
    voting_power: u64,
    shares: usize,
    consensus_key_generation: u64,
    nft_generation: u64,
    nft_asset_id: Option<String>,
    scope_bits: u8,
    operator_label: String,
    accrued_fees_zec: u64,
    accrued_fees_btc: u64,
    slash_count: usize,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct EscrowRoomDto {
    room_id: String,
    chain: String,
    label: String,
    pot_amount: u64,
    escrow_fee_bps: u16,
    escrow_address_hex: String,
    inner_threshold: u32,
    inner_total_shares: u32,
    status: String,
    settlement_path: Option<String>,
    signature_hex: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct EscrowDepositReceipt {
    chain: String,
    l1_txid: String,
    amount: u64,
    recipient_pq_addr: String,
    attestation_digest: String,
    quorum_voting_power: u64,
    total_voting_power: u64,
    verified_via_proxy_nft: bool,
    timestamp_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct EscrowWithdrawReceipt {
    chain: String,
    amount: u64,
    destination_l1_addr: String,
    threshold: u32,
    total_shares: u32,
    signing_validators: Vec<usize>,
    signature_hex: String,
    group_key_hex: String,
    verified: bool,
    timestamp_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
struct SecurityBudgetDto {
    total_bonded_um: u64,
    um_price_usd: f64,
    bonded_um_usd: f64,
    slashable_67pct_usd: f64,
    max_escrow_tvl_usd: f64,
    gross_escrow_tvl_usd: f64,
    risk_weighted_tvl_usd: f64,
    utilization_pct: f64,
    collateral_ratio: Option<f64>,
    safety_ratio_x: f64,
    nested_room_weight_x: f64,
    pzec_mint_seq: u64,
    pbtc_mint_seq: u64,
    mintable_enabled: bool,
}

#[derive(Clone, Debug, serde::Serialize)]
struct EscrowInfoResponse {
    zcash_escrow_pk: String,
    zcash_network: String,
    zcash_unified_address: String,
    zcash_ufvk: String,
    zcash_scanned_height: u32,
    zcash_tip_height: u32,
    zcash_scanner_connected: bool,
    bitcoin_p2tr_spk: String,
    zcash_quantum_recoverable: bool,
    zcash_qr_commitment: Option<String>,
    bitcoin_quantum_recoverable: bool,
    bitcoin_pq_tapleaf_root: Option<String>,
    total_shares: u32,
    threshold: u32,
    epoch: u64,
    security_budget: SecurityBudgetDto,
    validators: Vec<EscrowValidatorDto>,
    rooms: Vec<EscrowRoomDto>,
    deposits: Vec<EscrowDepositReceipt>,
    withdrawals: Vec<EscrowWithdrawReceipt>,
}

#[derive(Debug, serde::Deserialize)]
struct ZcashAddressQuery {
    recipient: String,
}

#[derive(Debug, serde::Deserialize)]
#[allow(dead_code)]
struct EvmDepositRequest {
    chain_id: u64,
    asset: String,
    amount_micro: u64,
    tx_hash: Option<String>,
    recipient_pq_addr: String,
    verify_live_rpc: Option<bool>,
    rpc_url: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct EvmDepositReceiptDto {
    chain_id: u64,
    chain_name: String,
    asset: String,
    amount_micro: u64,
    tx_hash: String,
    recipient_pq_addr: String,
    live_rpc_verified: bool,
    confirmations: u64,
    quorum_voting_power: u64,
    total_voting_power: u64,
    qmdb_root: String,
    timestamp_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_position: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_note_hex: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct EvmWithdrawRequest {
    chain_id: u64,
    asset: String,
    amount_micro: u64,
    recipient_evm_addr: String,
    #[serde(default)]
    pq_burn_tx_hash: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct EvmWithdrawReceiptDto {
    sequence: u64,
    chain_id: u64,
    chain_name: String,
    asset: String,
    amount_micro: u64,
    recipient_evm_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped_um_contract: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_burn_tx_hash: Option<String>,
    #[serde(default)]
    burn_verified: bool,
    #[serde(default)]
    penumbra_height: u64,
    qmdb_key: String,
    qmdb_root: String,
    mmr_proof_hex: String,
    mmr_verified: bool,
    timestamp_ms: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
struct EvmBridgeInfoResponse {
    chains: Vec<penumbra_consensus_simplex::EvmTestnetSpec>,
    qmdb_root: String,
    deposits: Vec<EvmDepositReceiptDto>,
    withdrawals: Vec<EvmWithdrawReceiptDto>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct TurnstileAssetDto {
    symbol: String,
    denom: String,
    cap: u64,
    migrated: u64,
    remaining: u64,
}

#[derive(Debug, serde::Deserialize)]
struct PoolMigrateItemRequest {
    asset: String,
    amount: u64,
    penumbra1_nullifier: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct PoolMigrateRequest {
    items: Vec<PoolMigrateItemRequest>,
    recipient_pq_addr: String,
    mode: Option<String>,
    qrom: Option<bool>,
    /// Optional hex-encoded signed `penumbra-1` transaction burning the legacy shielded note(s).
    /// When supplied, `pd` verifies & commits the `penumbra-1` burn via `App::deliver_tx_bytes`
    /// BEFORE admitting the `penumbra-2` `PoolMigrateIn` transaction (fail-closed atomic coupling).
    v1_burn_tx_hex: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PoolMigrateItemReceipt {
    asset: String,
    amount: u64,
    penumbra1_nullifier: String,
    output_position: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PoolMigrateReceiptDto {
    sequence: u64,
    mode: String,
    profile: String,
    recipient_pq_addr: String,
    height: u64,
    view: u64,
    epoch: u64,
    tx_count: usize,
    r1cs_constraints: usize,
    proof_bytes: usize,
    prove_ms: f64,
    block_ms: f64,
    zoda_root: String,
    items: Vec<PoolMigrateItemReceipt>,
    timestamp_ms: u64,
}

/// A consensus mint for a penumbra-1 migration. The recipient rebuilds its note from these
/// fields: `rseed = BLAKE3("penumbra2-ibc-mint-rseed", "<channel>:<seq>:false:<amount>")`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct MigrationMintDto {
    channel: String,
    seq: u64,
    denom: String,
    /// decimal string: amounts exceed JavaScript's 2^53 safe-integer range
    amount: String,
    receiver: String,
    position: u64,
    height: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
struct PoolMigrateInfoResponse {
    epoch: u64,
    anchor_root: String,
    assets: Vec<TurnstileAssetDto>,
    recent: Vec<PoolMigrateReceiptDto>,
    /// consensus mints from penumbra-1 migration withdrawals (newest first)
    minted: Vec<MigrationMintDto>,
}

#[derive(Debug, serde::Deserialize)]
struct EscrowDepositRequest {
    chain: String,
    l1_txid: String,
    amount: u64,
    recipient_pq_addr: String,
}

#[derive(Debug, serde::Deserialize)]
struct EscrowWithdrawRequest {
    chain: String,
    amount: u64,
    destination_l1_addr: String,
}

#[derive(Debug, serde::Deserialize)]
struct EscrowOpenRoomRequest {
    chain: String,
    label: String,
    pot_amount: u64,
    escrow_fee_bps: Option<u16>,
    total_shares: Option<u32>,
}

#[derive(Debug, serde::Deserialize)]
struct EscrowSettleRoomRequest {
    room_id: String,
    mode: String,
    winner_seat: Option<u32>,
    transcript_note: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct EscrowRotateProxyRequest {
    validator_index: usize,
    operator_label: Option<String>,
    scope_bits: Option<u8>,
}

#[derive(Debug, serde::Deserialize)]
struct EscrowSlashProxyRequest {
    validator_index: usize,
    fault_kind: String,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchCreateRequest {
    name: String,
    symbol: String,
    quote_asset: String,
    total_supply: u64,
    start_price_micro: u64,
    end_price_micro: u64,
    curve: CurveType,
    num_positions: u32,
    fee_bps: u16,
    description: Option<String>,
    icon_svg: Option<String>,
    #[serde(default)]
    charter_mode: CharterMode,
    #[serde(default)]
    subscription_target_quote: Option<u64>,
    #[serde(default)]
    permanent_treasury_bps: Option<u16>,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchSubscribeRequest {
    token_id: String,
    subscriber: Option<String>,
    quote_amount: u64,
    #[serde(default)]
    token_id_hash_hex: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchFinalizeRequest {
    token_id: String,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchOpenDerivativeRequest {
    token_id: String,
    kind: DerivativeKind,
    owner: Option<String>,
    shares: u64,
    #[serde(default)]
    strike_price_micro: u64,
    collateral_micro: u64,
    #[serde(default = "default_deriv_duration")]
    duration_blocks: u64,
}

fn default_deriv_duration() -> u64 {
    300
}

#[derive(Debug, serde::Deserialize)]
struct LaunchSettleDerivativeRequest {
    token_id: String,
    position_id: u64,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchAttachLegalRequest {
    token_id: String,
    jurisdiction: String,
    entity_name: String,
    file_number: String,
    registered_agent: String,
    formation_order_id: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchTreasuryAllocateRequest {
    token_id: String,
    asset_symbol: String,
    quote_amount: u64,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchTradeRequest {
    token_id: String,
    trader: Option<String>,
    is_buy: bool,
    amount_in: u64,
    simulate_sniper_race: Option<bool>,
}

#[derive(Debug, serde::Serialize)]
struct LaunchTradeResponse {
    fills: Vec<BatchFillReceipt>,
    token: LaunchedToken,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchProposeRequest {
    token_id: String,
    title: String,
    description: String,
    action: GovernanceAction,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchVoteRequest {
    token_id: String,
    proposal_id: u64,
    voter_secret_tag: String,
    voting_power: u64,
    support: bool,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchExecuteRequest {
    token_id: String,
    proposal_id: u64,
}

#[derive(Debug, serde::Deserialize)]
struct LaunchAddLpRequest {
    token_id: String,
    owner: Option<String>,
    price_micro_quote: u64,
    token_reserve: u64,
    quote_reserve: u64,
}

#[derive(Debug, serde::Deserialize)]
struct PerpOpenRequest {
    market_id: String,
    is_long: bool,
    margin_micro: u64,
    leverage_x: f64,
}

#[derive(Debug, serde::Deserialize)]
struct PerpAddMarginRequest {
    position_id: u64,
    added_margin_micro: u64,
}

#[derive(Debug, serde::Deserialize)]
struct PerpCloseRequest {
    position_id: u64,
}

#[derive(Debug, serde::Deserialize)]
struct PerpMarkUpdateRequest {
    market_id: String,
    mark_price_micro: u64,
}

#[derive(Debug, serde::Deserialize)]
struct ChatQueryParams {
    token_id: String,
    #[serde(default)]
    viewer_bps: u16,
    #[serde(default)]
    mute_below_bps: u16,
}

#[derive(Debug, serde::Deserialize)]
struct ChatSendRequest {
    token_id: String,
    sender_label: Option<String>,
    sender_bps: u16,
    min_read_bps: u16,
    body: String,
}

#[derive(Debug, serde::Deserialize)]
struct ChatVerifyRequest {
    token_id: String,
    held_shares: u64,
}

struct PqBridgeState {
    pool: PqShieldedPool,
    zcash_frost: ZcashFrostCommittee,
    bitcoin_frost: BitcoinTaprootCommittee,
    stake_allocation: StakeWeightedAllocation,
    security_budget: EscrowSecurityBudget,
    proxy_registry: EscrowProxyRegistry,
    proxy_signers: BTreeMap<usize, (Hash32, SimplexValidatorNode)>,
    proxy_view: u64,
    zec_rooms: BTreeMap<String, ZcashNestedEscrowRoom>,
    btc_rooms: BTreeMap<String, BitcoinNestedEscrowRoom>,
    room_records: BTreeMap<String, EscrowRoomDto>,
    seen_escrow_deposits: std::collections::HashSet<(String, String)>,
    deposits: Vec<EscrowDepositReceipt>,
    withdrawals: Vec<EscrowWithdrawReceipt>,
    evm_qmdb: penumbra_consensus_simplex::QmdbStore,
    evm_withdrawals_path: PathBuf,
    epoch_rotation_proofs: BTreeMap<u64, Vec<u8>>,
    seen_evm_deposits: std::collections::HashSet<(u64, String)>,
    evm_deposits: Vec<EvmDepositReceiptDto>,
    evm_withdrawals: Vec<EvmWithdrawReceiptDto>,
    evm_next_seq: u64,
    migration_receipts: Vec<PoolMigrateReceiptDto>,
    migration_seq: u64,
    /// penumbra-1 → penumbra-2 migrations minted by consensus (newest first, bounded).
    migration_mints: Vec<MigrationMintDto>,
    launchpad: TokenLaunchpad,
    perps: ShieldedPerpEngine,
    margin: LendingMarginEngine,
    tournament: PqLiquidityTournamentEngine,
    chat: TieredSyndicateChat,
    market_state_path: PathBuf,
    marketplace: EncryptedMarketplace,
    /// Maps marketplace `order_id` -> on-chain shielded `escrow_id` verified in `pool.active_escrows`.
    order_escrows: BTreeMap<String, [u8; 32]>,
    /// Prevents reusing the same on-chain `escrow_id` across two marketplace orders.
    linked_escrows: std::collections::HashSet<[u8; 32]>,
    /// Maps margin engine `offer_id` (u64) -> on-chain shielded `LoanOfferOpen` `offer_id` (Hash32).
    margin_offer_links: BTreeMap<u64, [u8; 32]>,
    linked_loan_offers: std::collections::HashSet<[u8; 32]>,
    /// Maps margin engine `position_id` (u64) -> on-chain shielded `MarginPositionOpen` `position_id` (Hash32).
    margin_pos_links: BTreeMap<u64, [u8; 32]>,
    linked_margin_positions: std::collections::HashSet<[u8; 32]>,
    /// Tracks how much of `pool.syndicate_treasuries[(token_id_hash, quote_asset)]` has already been
    /// credited into `launchpad` subscriptions so one on-chain tx cannot be claimed twice.
    syndicate_treasury_accounted: BTreeMap<([u8; 32], [u8; 32]), u128>,
    registry: OnChainRegistry,
    chain_tape: Vec<ChainTapeEvent>,
    next_tape_id: u64,
    custody_info: CustodyEpochInfo,
    zoda_cfg: ZodaConfig,
    height: u64,
    view: u64,
    slot_ms: u64,
    empty_block_interval_ms: u64,
    nullified_slots: u64,
    last_app_hash: Hash32,
    last_block_time_ms: u64,
    last_block_tx_count: usize,
    last_zoda_root: Hash32,
    last_notarize_bytes: usize,
    last_finalize_bytes: usize,
    last_block_ms: f64,
    da_blocks: Vec<ZodaEncodedBlock>,
    tm_bridge: SimplexTendermintBridge,
    pq_state_path: PathBuf,
    encrypted_notes_path: PathBuf,
    da_pins_dir: PathBuf,
    da_stored_bytes: u64,
    da_uploads_in_flight: std::collections::HashSet<Hash32>,
    consensus_faults: Vec<ConsensusFaultEvidence>,
    ibc_relayed_msgs: u64,
    encrypted_notes: Vec<PqEncryptedNoteEntry>,
    encrypted_notes_dirty: bool,
    encrypted_notes_write_lock: Arc<Mutex<()>>,
    rollup_exec_proofs_path: PathBuf,
    rollup_exec_proofs_dirty: bool,
    rollup_exec_proofs_write_lock: Arc<Mutex<()>>,
    rollup_exec_proofs: BTreeMap<u64, (Vec<[u8; 32]>, penumbra_consensus_simplex::QmdbInclusionProof)>,
    app_version: u64,
    chain_halted: bool,
    next_upgrade_height: Option<u64>,
    chain_id: String,
    node_role: String,
    genesis_unix_ms: u64,
    nullify_timeout_ms: u64,
    epoch_upper_depth: usize,
    last_header_digest: Hash32,
    active_validator_entries: Vec<crate::pq::ValidatorPublicEntry>,
    archived_blocks: BTreeMap<u64, crate::simplex_join::ArchivedBlockDto>,
    verified_blocks: u64,
    /// Maps PQ `DexPositionOpen` `nonce` and `position_id_from_nonce(&nonce)` -> SDK `position::Id` bytes.
    pq_dex_positions_path: PathBuf,
    pq_dex_positions: HashMap<Hash32, [u8; 32]>,
    /// Verified realized reserves of closed SDK DEX positions (hex `position_id` -> `(pq_a1, r1, pq_a2, r2)`).
    /// Binds `DexPositionWithdraw` fail-closed against actual closed reserves (prevents self-minting).
    closed_dex_reserves_path: PathBuf,
    closed_dex_reserves: BTreeMap<String, (Hash32, u64, Hash32, u64)>,
    pow_faucet_challenges: HashMap<String, PowFaucetChallenge>,
    pow_faucet_verified_total: u64,
    pow_faucet_dripped_um_micro: u128,
    gov_proposals_path: PathBuf,
    gov_proposals: BTreeMap<u64, GovProposalRecord>,
    gov_vote_snapshots_path: PathBuf,
    eth_lc_path: PathBuf,
    eth_lc: penumbra_consensus_simplex::eth_light_client::EthLightClientStore,
    bsc_lc_path: PathBuf,
    bsc_lc: penumbra_consensus_simplex::bsc_light_client::BscLightClientStore,
    tempo_lc_path: PathBuf,
    tempo_lc: penumbra_consensus_simplex::tempo_light_client::TempoLightClientStore,
    interop_turnstile_path: PathBuf,
    interop_turnstile: penumbra_consensus_simplex::interop_turnstile::InteropTurnstile,
    base_lc_path: PathBuf,
    base_lc: penumbra_consensus_simplex::l2_light_client::BaseLightClientStore,
    arb_lc_path: PathBuf,
    arb_lc: penumbra_consensus_simplex::l2_light_client::ArbLightClientStore,
    inj_lc_path: PathBuf,
    inj_lc: penumbra_consensus_simplex::cometbft_light_client::CometBftLightClientStore,
    dot_lc_path: PathBuf,
    dot_lc: penumbra_consensus_simplex::polkadot_light_client::PolkadotLightClientStore,
    fast_bridge_path: PathBuf,
    fast_bridge: penumbra_consensus_simplex::fast_bridge::FastBridgeStore,
    dex_intents_path: PathBuf,
    dex_intents: penumbra_consensus_simplex::intents::DexIntentStore,
    dex_intent_escrow_seed: [u8; 32],
    syndicate_rollups: penumbra_consensus_simplex::syndicate_rollup::SyndicateRollupStore,
}

/// Options for running `pd simplex-start` as a permissionless, stake-free observer / full node
/// that syncs blocks from any bootstrap RPC endpoint and cryptographically verifies every block's
/// ZODA DA commitment and `> 2/3` PQ Simplex quorum certificate.
#[derive(Clone, Debug)]
pub struct SimplexObserverOptions {
    pub bootstrap_url: String,
    pub validators_public_file: Option<PathBuf>,
}

/// Options for running `pd simplex-start` as one isolated-secret validator in a real
/// multi-process X25519+ML-KEM-768 TCP P2P Simplex BFT + ZODA DA cluster replicating
/// BOTH Penumbra v1 `App` (gRPC/DEX/Cnidarium) AND `penumbra-2` PQ shielded pool state.
#[derive(Clone, Debug)]
pub struct SimplexP2pOptions {
    pub validator_index: usize,
    pub p2p_bind: SocketAddr,
    pub peers: Vec<SocketAddr>,
    pub zoda_k: usize,
    pub genesis_unix_ms: u64,
    pub nullify_timeout_ms: u64,
    pub validator_seed_file: Option<PathBuf>,
    pub validators_public_file: Option<PathBuf>,
    pub epoch_upper_depth: Option<usize>,
}

/// Detect whether `pd` is running in strict Penumbra Mainnet lockdown mode.
///
/// Fail-closed by default: returns `true` for every chain ID unless `--unsafe-devnet`
/// (or `PENUMBRA_UNSAFE_DEVNET=1`) is explicitly set. `chain_id == "penumbra-1"` and
/// `PENUMBRA_MAINNET_MODE=1` ALWAYS force strict mainnet lockdown regardless of flags.
pub fn is_mainnet_mode(chain_id: &str, unsafe_devnet: bool) -> bool {
    if std::env::var("PENUMBRA_MAINNET_MODE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
        || chain_id.eq_ignore_ascii_case("penumbra-1")
    {
        return true;
    }
    let env_devnet = std::env::var("PENUMBRA_UNSAFE_DEVNET")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    !(unsafe_devnet || env_devnet)
}

/// Encrypted note inbox entry exposed via `GET /pq/notes?since=<pos>` for Zafu's background scanner.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PqEncryptedNoteEntry {
    position: u64,
    height: u64,
    commitment_hex: String,
    memo_hex: String,
}

#[derive(Debug, serde::Deserialize)]
struct PqNotesQuery {
    #[serde(default)]
    since: u64,
    #[serde(default)]
    limit: Option<usize>,
}

struct PendingPqTx {
    tx_bytes: Vec<u8>,
    encrypted_memos: Vec<String>,
    swap_recipient: Option<penumbra_pq_pool::PqAddress>,
    reply: oneshot::Sender<PqSubmitTxResponse>,
}

#[derive(Debug, serde::Deserialize)]
struct FaucetRequest {
    address: String,
    um: Option<u64>,
    usdc: Option<u64>,
    opzec: Option<u64>,
    pbtc: Option<u64>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct FaucetMintedItem {
    symbol: String,
    denom: String,
    amount_base: u64,
    display_amount: String,
}

#[derive(Clone, Debug, serde::Serialize)]
struct FaucetResponse {
    ok: bool,
    address: String,
    height: u64,
    minted: Vec<FaucetMintedItem>,
}

struct PendingFaucetMint {
    address: SdkAddress,
    address_str: String,
    notes: Vec<(String, penumbra_sdk_asset::asset::Metadata, u64, String)>,
    reply: oneshot::Sender<Result<FaucetResponse, String>>,
}

struct PendingIbcRelay {
    raw_actions: Vec<(String, Vec<u8>)>,
    reply: oneshot::Sender<Result<(u64, String, Vec<tendermint::abci::Event>), String>>,
}

#[derive(Debug, serde::Deserialize)]
struct DevnetPqFaucetRequest {
    recipient_pq_addr: String,
    denom: String,
    amount: u64,
}

#[derive(Debug, serde::Serialize)]
struct DevnetPqFaucetResponse {
    ok: bool,
    denom: String,
    amount: u64,
    position: u64,
    note_hex: String,
}

#[derive(Debug, serde::Deserialize)]
struct DexMmCloseRequest {
    recipient_pq_addr: String,
    nonces_hex: Vec<String>,
}

#[derive(Debug, serde::Serialize)]
struct DexMmRefundedNote {
    denom: String,
    amount: u64,
    position: u64,
    note_hex: String,
}

#[derive(Debug, serde::Serialize)]
struct DexMmCloseResponse {
    ok: bool,
    closed: usize,
    refunded: Vec<DexMmRefundedNote>,
}

struct PendingDexMmClose {
    recipient_addr: penumbra_pq_pool::PqAddress,
    nonces: Vec<Hash32>,
    reply: oneshot::Sender<Result<DexMmCloseResponse, String>>,
}

struct PowFaucetChallenge {
    seed: [u8; 32],
    recipient: String,
    is_pq_addr: bool,
    asset: &'static str,
    denom: &'static str,
    decimals: u32,
    reward_per_proof_base: u64,
    max_proofs: u64,
    log_size: u32,
    num_queries: usize,
    grind_bits: u32,
    accepted_rounds: std::collections::BTreeSet<u64>,
    created_at_ms: u64,
    claimed: bool,
}

const POW_FAUCET_TTL_MS: u64 = 30 * 60 * 1000;
const POW_FAUCET_MAX_CHALLENGES: usize = 4096;

fn pow_faucet_asset_spec(asset: &str) -> Option<(&'static str, &'static str, u32, u64, u64)> {
    match asset.trim().to_ascii_lowercase().as_str() {
        "" | "um" | "tum" | "upenumbra" => Some(("UM", "upenumbra", 6, 5 * 1_000_000, 20)),
        _ => None,
    }
}

fn format_pow_amount(amount_base: u64, decimals: u32, symbol: &str) -> String {
    let scale = 10f64.powi(decimals as i32);
    format!("{:.4} {}", amount_base as f64 / scale, symbol)
}

#[derive(Debug, serde::Deserialize)]
struct PowFaucetChallengeRequest {
    address: String,
    #[serde(default)]
    asset: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct PowFaucetSubmitRequest {
    challenge_id: String,
    round_index: u64,
    proof_hex: String,
}

#[derive(Debug, serde::Deserialize)]
struct PowFaucetClaimRequest {
    challenge_id: String,
}

/// Atomically persist PQ pool state with `fsync` before rename so power loss never corrupts the snapshot.
/// Public compute-credit market state: providers, SKUs (model, price, capacity, outstanding,
/// backing) and open channels.
async fn handle_compute_market(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st.bridge.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let m = &g.pool.compute;
    let skus: Vec<_> = m
        .skus
        .values()
        .map(|s| {
            serde_json::json!({
                "sku_id": hex::encode(s.sku_id),
                "provider_id": hex::encode(s.provider_id),
                "model_id": hex::encode(s.model_id),
                "credit_denom": penumbra_pq_pool::compute::credit_denom(&s.sku_id),
                "ai_tokens_per_credit": s.ai_tokens_per_credit,
                "price_um": s.price_um,
                "capacity_per_epoch": s.capacity_per_epoch,
                "mint_cap": s.mint_cap(),
                "outstanding": s.outstanding,
                "backing_um": s.backing_um.to_string(),
            })
        })
        .collect();
    let providers: Vec<_> = m
        .providers
        .values()
        .map(|p| serde_json::json!({
            "provider_id": hex::encode(p.provider_id),
            "nft_seq": p.nft_seq,
            "bond_um": p.bond_um,
            "skus": p.skus.iter().map(hex::encode).collect::<Vec<_>>(),
            "exited": p.exited,
            "slashed": p.slashed,
            "endpoint": p.endpoint,
            "registered_height": p.registered_height,
            "settled_units": p.settled_units,
            "settled_um": p.settled_um.to_string(),
            "channels_settled": p.channels_settled,
            "channels_expired": p.channels_expired,
            "exit_height": p.exit_height,
            "bond_claimed": p.bond_claimed,
        }))
        .collect();
    let channels: Vec<_> = m
        .channels
        .values()
        .map(|c| {
            let sku_opt = m.skus.get(&c.sku_id);
            serde_json::json!({
                "channel_id": hex::encode(c.channel_id),
                "sku_id": hex::encode(c.sku_id),
                "provider_id": sku_opt.map(|s| hex::encode(s.provider_id)),
                "price_um": sku_opt.map(|s| s.price_um),
                "credits": c.credits,
                "hash_root": hex::encode(c.hash_root),
                "expiry_height": c.expiry_height,
                "settled_units": c.settled_units,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "height": m.height, "providers": providers, "skus": skus, "channels": channels })))
}

/// Hub registry of open-source models, each with the SKUs (providers) that serve it.
async fn handle_compute_models(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st.bridge.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let m = &g.pool.compute;
    let models: Vec<_> = m
        .models
        .values()
        .map(|r| {
            let skus: Vec<_> = m
                .skus
                .values()
                .filter(|s| s.model_id == r.model_id && m.providers.get(&s.provider_id).map_or(false, |p| !p.exited))
                .map(|s| serde_json::json!({
                    "sku_id": hex::encode(s.sku_id),
                    "provider_id": hex::encode(s.provider_id),
                    "ai_tokens_per_credit": s.ai_tokens_per_credit,
                    "price_um": s.price_um,
                    "available_credits": s.mint_cap().saturating_sub(s.outstanding),
                    "endpoint": m.providers.get(&s.provider_id).and_then(|p| p.endpoint.clone()),
                    "provider": m.providers.get(&s.provider_id).map(|p| serde_json::json!({
                        "bond_um": p.bond_um,
                        "registered_height": p.registered_height,
                        "settled_units": p.settled_units,
                        "channels_settled": p.channels_settled,
                        "channels_expired": p.channels_expired,
                    })),
                }))
                .collect();
            serde_json::json!({
                "model_id": hex::encode(r.model_id),
                "name": r.name,
                "license": r.license,
                "format": r.format,
                "total_bytes": r.total_bytes,
                "parent_model_id": r.parent_model_id.map(hex::encode),
                "published_height": r.published_height,
                "skus": skus,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "models": models })))
}

fn atomic_write_fsync_mode(
    path: &std::path::Path,
    bytes: &[u8],
    secret_0600: bool,
) -> Result<(), String> {
    use std::io::Write as _;
    static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    if !parent_dir.as_os_str().is_empty() {
        let _ = std::fs::create_dir_all(parent_dir);
    }
    let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state");
    let tmp = path.with_file_name(format!("{fname}.{}.{}.tmp", std::process::id(), seq));
    let res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if secret_0600 {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        if let Ok(dir) = std::fs::File::open(parent_dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("atomic write {}: {e}", path.display()));
    }
    Ok(())
}

fn atomic_write_fsync(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_fsync_mode(path, bytes, false)
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            return Err(format!("upstream response exceeded {max_bytes} byte limit"));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("upstream stream read failed: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("upstream response exceeded {max_bytes} byte limit"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn persist_pq_pool_fsync(path: &std::path::Path, bytes: &[u8]) {
    if let Err(e) = atomic_write_fsync(path, bytes) {
        tracing::warn!(path = %path.display(), error = %e, "failed atomic persistence");
    }
}

/// Strictly validate `(evm_chain_id, token_contract, asset_id)` for outbound `IbcV2EvmBurn` flows
/// so no foreign/worthless token can be substituted for a chain's native gas asset or deflate
/// another bucket's turnstile supply cap. Returns `(packet_asset_symbol, export_denom)`.
fn validate_ibcv2_evm_burn_flow(
    evm_chain_id: u64,
    token_contract: [u8; 20],
    asset_id: [u8; 32],
) -> Result<(String, String), String> {
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(evm_chain_id)
        .map_err(|e| format!("unsupported evm_chain_id {evm_chain_id}: {e}"))?;
    if token_contract == [0u8; 20] {
        let native_id = asset_id_from_denom(&spec.native_symbol);
        if asset_id != native_id {
            return Err(format!(
                "IbcV2EvmBurn native asset mismatch for chain {evm_chain_id}: expected {}",
                spec.native_symbol
            ));
        }
        return Ok((spec.native_symbol.clone(), spec.native_symbol));
    }
    let canonical =
        penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(evm_chain_id, token_contract);
    if asset_id != asset_id_from_denom(&canonical) {
        return Err(format!(
            "IbcV2EvmBurn ERC20 asset mismatch for chain {evm_chain_id}: expected {canonical}"
        ));
    }
    let pkt_asset = if canonical == "upenumbra" {
        "UM".to_string()
    } else {
        canonical.clone()
    };
    Ok((pkt_asset, canonical))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedSimplexEpochState {
    last_view: u64,
    epoch_rotation_proofs_hex: BTreeMap<u64, String>,
}

fn load_simplex_epoch_state(path: &std::path::Path) -> Option<(u64, BTreeMap<u64, Vec<u8>>)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let parsed: PersistedSimplexEpochState = serde_json::from_str(&raw).ok()?;
    let mut proofs = BTreeMap::new();
    for (epoch, h) in parsed.epoch_rotation_proofs_hex {
        if let Ok(bytes) = hex::decode(h.trim()) {
            proofs.insert(epoch, bytes);
        }
    }
    Some((parsed.last_view, proofs))
}

/// Crash-recovery write-ahead log persisted before `app.commit()` so a crash between
/// Cnidarium JMT commit and `evm_qmdb.commit_batch()` deterministically replays the
/// exact height-H QMDB ops on restart.
#[derive(serde::Serialize, serde::Deserialize)]
struct PendingQmdbBatch {
    height: u64,
    ops: Vec<penumbra_consensus_simplex::QmdbOp>,
}

fn reconcile_pending_qmdb_batch(
    data_dir: &std::path::Path,
    current_height: u64,
    last_app_hash: &[u8; 32],
) -> Result<()> {
    let wal_path = data_dir.join("pending_qmdb_batch.postcard");
    if !wal_path.exists() {
        return Ok(());
    }
    let raw = std::fs::read(&wal_path)
        .with_context(|| format!("read {}", wal_path.display()))?;
    let mut wal: PendingQmdbBatch = postcard::from_bytes(&raw)
        .map_err(|e| anyhow!("corrupt {}: {e:?}", wal_path.display()))?;
    if current_height > 0 && wal.height == current_height {
        let mut qmdb = penumbra_consensus_simplex::QmdbStore::open(data_dir.join("evm_qmdb"))
            .map_err(|e| anyhow!("open evm_qmdb for WAL reconciliation: {e}"))?;
        if qmdb.get(b"consensus/jmt_app_hash") != Some(last_app_hash.as_slice()) {
            wal.ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                key: b"consensus/jmt_app_hash".to_vec(),
                value: last_app_hash.to_vec(),
            });
            qmdb.commit_batch(&wal.ops)
                .map_err(|e| anyhow!("reconcile evm_qmdb WAL at height {current_height}: {e}"))?;
            tracing::warn!(
                height = current_height,
                ops = wal.ops.len(),
                "reconciled pending_qmdb_batch WAL into evm_qmdb after interrupted commit"
            );
        }
    }
    let _ = std::fs::remove_file(&wal_path);
    Ok(())
}

/// Collect outbound `ibcv2/packets/<chain_id>/<seq>` QMDB operations and pending receipts
/// WITHOUT mutating `evm_qmdb` or `g`, so the block driver commits them in ONE atomic batch
/// alongside `jmt_app_hash`, `syndicate_rollups_root`, `rollup_exec`, and epoch rotations.
struct PendingIbcV2PacketCommit {
    seq: u64,
    chain_id: u64,
    chain_name: String,
    asset: String,
    export_denom: String,
    amount_micro: u64,
    clean_addr: String,
    wrapped_um_contract: Option<String>,
    burn_hash_hex: String,
    qmdb_key_str: String,
    pkt_payload: String,
    block_height: u64,
}

fn collect_consensus_ibcv2_packet_ops(
    g: &PqBridgeState,
    block_height: u64,
) -> (Vec<penumbra_consensus_simplex::QmdbOp>, u64, Vec<PendingIbcV2PacketCommit>) {
    let mut ops = Vec::new();
    let mut receipts = Vec::new();
    let mut next_seq = g.evm_next_seq.max(1);
    let mut seen_burns = std::collections::HashSet::new();
    for pkt in &g.pool.pending_ibcv2_packets {
        let burn_hash_hex = hex::encode(pkt.tx_effect_hash);
        let consumed_key = format!("ibcv2/consumed_burns/{burn_hash_hex}/{}", pkt.sequence);
        if !seen_burns.insert(consumed_key.clone()) || g.evm_qmdb.get(consumed_key.as_bytes()).is_some() {
            continue;
        }
        let Ok(spec) = penumbra_consensus_simplex::evm_testnet_by_id(pkt.evm_chain_id) else {
            continue;
        };
        let (asset, export_denom) = match validate_ibcv2_evm_burn_flow(
            pkt.evm_chain_id,
            pkt.token_contract,
            pkt.asset_id,
        ) {
            Ok(pair) => pair,
            Err(reason) => {
                tracing::warn!(burn = %burn_hash_hex, %reason, "skipping invalid IbcV2EvmBurn packet");
                continue;
            }
        };
        let seq = next_seq;
        next_seq = seq.saturating_add(1);
        let clean_addr = format!("0x{}", hex::encode(pkt.recipient_evm_addr));
        let qmdb_key_str = format!("ibcv2/packets/{}/{}", spec.chain_id, seq);
        let pkt_payload = format!("{}:{}:{}:{}", spec.chain_id, asset, pkt.amount, clean_addr);
        ops.push(penumbra_consensus_simplex::QmdbOp::Put {
            key: qmdb_key_str.as_bytes().to_vec(),
            value: pkt_payload.as_bytes().to_vec(),
        });
        ops.push(penumbra_consensus_simplex::QmdbOp::Put {
            key: consumed_key.as_bytes().to_vec(),
            value: format!("{}:{}", spec.chain_id, seq).into_bytes(),
        });
        receipts.push(PendingIbcV2PacketCommit {
            seq,
            chain_id: spec.chain_id,
            chain_name: spec.name.clone(),
            wrapped_um_contract: if asset == "UM" { spec.wrapped_um_contract.clone() } else { None },
            asset,
            export_denom: export_denom.to_string(),
            amount_micro: pkt.amount,
            clean_addr,
            burn_hash_hex,
            qmdb_key_str,
            pkt_payload,
            block_height,
        });
    }
    if !receipts.is_empty() {
        ops.push(penumbra_consensus_simplex::QmdbOp::Put {
            key: b"ibcv2/meta/next_seq".to_vec(),
            value: next_seq.to_be_bytes().to_vec(),
        });
    }
    (ops, next_seq, receipts)
}

fn apply_committed_consensus_ibcv2_packets(
    g: &mut PqBridgeState,
    qmdb_root: [u8; 32],
    new_next_seq: u64,
    pending: Vec<PendingIbcV2PacketCommit>,
) {
    if pending.is_empty() {
        return;
    }
    g.evm_next_seq = new_next_seq;
    for item in pending {
        let (mmr_proof_hex, mmr_verified) = match g.evm_qmdb.prove_inclusion(item.qmdb_key_str.as_bytes()) {
            Some(ref p) => {
                let ok = penumbra_consensus_simplex::verify_qmdb_inclusion(
                    &qmdb_root,
                    item.qmdb_key_str.as_bytes(),
                    item.pkt_payload.as_bytes(),
                    p,
                );
                let hex_p = postcard::to_allocvec(p).map(hex::encode).unwrap_or_default();
                (hex_p, ok)
            }
            None => (String::new(), false),
        };
        g.interop_turnstile
            .record_outbound_export(item.chain_id, &item.export_denom, item.amount_micro);
        g.evm_withdrawals.push(EvmWithdrawReceiptDto {
            sequence: item.seq,
            chain_id: item.chain_id,
            chain_name: item.chain_name,
            asset: item.asset,
            amount_micro: item.amount_micro,
            recipient_evm_addr: item.clean_addr,
            wrapped_um_contract: item.wrapped_um_contract,
            pq_burn_tx_hash: Some(item.burn_hash_hex),
            burn_verified: true,
            penumbra_height: item.block_height,
            qmdb_key: item.qmdb_key_str,
            qmdb_root: hex::encode(qmdb_root),
            mmr_proof_hex,
            mmr_verified,
            timestamp_ms: now_unix_ms(),
        });
    }
    if let Err(e) = g.interop_turnstile.save(&g.interop_turnstile_path) {
        tracing::error!(error = %e, "failed to persist interop_turnstile");
    }
    if g.evm_withdrawals.len() > 4096 {
        let drain = g.evm_withdrawals.len() - 4096;
        g.evm_withdrawals.drain(0..drain);
    }
    if let Ok(json_bytes) = serde_json::to_vec_pretty(&g.evm_withdrawals) {
        if let Err(e) = atomic_write_fsync(&g.evm_withdrawals_path, &json_bytes) {
            tracing::error!(error = %e, "failed to persist evm_withdrawals");
        }
    }
}

fn persist_simplex_epoch_state(
    path: &std::path::Path,
    last_view: u64,
    proofs: &BTreeMap<u64, Vec<u8>>,
) {
    let state = PersistedSimplexEpochState {
        last_view,
        epoch_rotation_proofs_hex: proofs
            .iter()
            .map(|(e, b)| (*e, hex::encode(b)))
            .collect(),
    };
    let Ok(bytes) = serde_json::to_vec(&state) else {
        return;
    };
    if let Err(e) = atomic_write_fsync(path, &bytes) {
        tracing::warn!(path = %path.display(), error = %e, "failed to persist simplex epoch state");
    }
}

const PREVERIFY_CACHE_CAP: usize = 4096;
/// Default blocks per Tachyon epoch rollover (~1 hour @ 2 s slot).
/// Override via `PENUMBRA_PQ_EPOCH_BLOCKS` (e.g., lower values for pruning drills, higher on mainnet).
/// Default idle heartbeat block interval when no transactions are queued (60 s).
/// Set `--empty-block-interval-ms 0` (or `<= slot_ms`) to restore continuous empty blocks.
pub const DEFAULT_EMPTY_BLOCK_INTERVAL_MS: u64 = 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockWaitMode {
    /// Produce on the active `slot_ms` cadence (startup, continuous mode, overflow, or 1-block `app_hash` follow-up).
    Active(Duration),
    /// Idle: wait for the first incoming tx/faucet/ibc item OR `heartbeat_wait`.
    /// If woken by incoming activity before `min_slot_wait` has elapsed, sleep `min_slot_wait` to respect `slot_ms`.
    Idle {
        min_slot_wait: Duration,
        heartbeat_wait: Duration,
    },
}

struct BlockPacer {
    slot_dur: Duration,
    empty_interval: Option<Duration>,
    last_block_at: Option<Instant>,
    need_followup_block: bool,
}

impl BlockPacer {
    fn new(slot_ms: u64, empty_block_interval_ms: u64) -> Self {
        let clamped_slot_ms = slot_ms.max(200);
        let slot_dur = Duration::from_millis(clamped_slot_ms);
        let empty_interval = (empty_block_interval_ms > clamped_slot_ms)
            .then(|| Duration::from_millis(empty_block_interval_ms));
        Self {
            slot_dur,
            empty_interval,
            last_block_at: None,
            // Emit 1 startup block immediately to attest genesis / verify liveness after restart.
            need_followup_block: true,
        }
    }

    fn is_on_demand(&self) -> bool {
        self.empty_interval.is_some()
    }

    fn next_wait_mode(&self, now: Instant, has_overflow: bool) -> BlockWaitMode {
        if self.empty_interval.is_none() || self.need_followup_block || has_overflow {
            let wait = self
                .last_block_at
                .map(|prev| self.slot_dur.saturating_sub(now.saturating_duration_since(prev)))
                .unwrap_or(Duration::ZERO);
            return BlockWaitMode::Active(wait);
        }
        let hb = self.empty_interval.expect("checked is_some above");
        let elapsed = self
            .last_block_at
            .map(|prev| now.saturating_duration_since(prev))
            .unwrap_or(Duration::ZERO);
        BlockWaitMode::Idle {
            min_slot_wait: self.slot_dur.saturating_sub(elapsed),
            heartbeat_wait: hb.saturating_sub(elapsed),
        }
    }

    fn record_block(&mut self, started_at: Instant, had_activity: bool) {
        self.last_block_at = Some(started_at);
        self.need_followup_block = had_activity;
    }
}

pub const DEFAULT_PQ_EPOCH_BLOCKS: u64 = 1800;
const DEFAULT_FAUCET_RPM: usize = 30;
const DEFAULT_SUBMIT_TX_RPS: usize = 256;
const DEFAULT_PUBLIC_MUTATION_RPM: usize = 60;
const DEFAULT_FLYCLIENT_RPM: usize = 10;
const MAX_RECIPIENT_HINTS: usize = 16_384;
const MAX_GOV_PROPOSALS: usize = 1_024;

pub(crate) fn effective_pq_epoch_blocks() -> u64 {
    std::env::var("PENUMBRA_PQ_EPOCH_BLOCKS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_PQ_EPOCH_BLOCKS)
        .max(1)
}

fn env_usize_or(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(default)
}

struct SlidingWindowLimiter {
    hits: Mutex<VecDeque<Instant>>,
    window: Duration,
    max_requests: usize,
}

impl SlidingWindowLimiter {
    fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            hits: Mutex::new(VecDeque::with_capacity(max_requests.min(1024))),
            window,
            max_requests,
        }
    }

    fn allow(&self) -> bool {
        if self.max_requests == 0 {
            return true;
        }
        let now = Instant::now();
        let mut q = match self.hits.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= self.window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_requests {
            return false;
        }
        q.push_back(now);
        true
    }
}

struct PreverifiedEntry {
    tx: PqTransaction,
    metrics: penumbra_pq_pool::TxVerifyMetrics,
    verified_min_profile: penumbra_pq_pool::SecurityProfile,
}

struct PreverifyCache {
    entries: HashMap<Hash32, (u64, PreverifiedEntry)>,
    order: VecDeque<(u64, Hash32)>,
    next_seq: u64,
    cap: usize,
}

impl PreverifyCache {
    fn new(cap: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(cap.min(1024)),
            order: VecDeque::with_capacity(cap.min(1024)),
            next_seq: 0,
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, key: Hash32, entry: PreverifiedEntry) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(key, (seq, entry));
        self.order.push_back((seq, key));
        let max_order = self.cap.saturating_mul(2);
        while self.entries.len() > self.cap || self.order.len() > max_order {
            let Some((old_seq, old_key)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&old_key).is_some_and(|(s, _)| *s == old_seq) {
                self.entries.remove(&old_key);
            }
        }
    }

    fn take_if_valid(
        &mut self,
        key: &Hash32,
        anchors: &std::collections::BTreeSet<Hash32>,
        min_profile: penumbra_pq_pool::SecurityProfile,
    ) -> Option<(PqTransaction, penumbra_pq_pool::TxVerifyMetrics)> {
        let (_, entry) = self.entries.remove(key)?;
        if entry.verified_min_profile >= min_profile && anchors.contains(&entry.tx.body.anchor_root) {
            Some((entry.tx, entry.metrics))
        } else {
            None
        }
    }
}

use crate::dex_candles::{DexCandleStore, DexExecutionRecord};

fn extract_execution_record(
    height: u64,
    time_ms: u64,
    start: penumbra_sdk_asset::asset::Id,
    end: penumbra_sdk_asset::asset::Id,
    exec: &penumbra_sdk_dex::SwapExecution,
) -> Option<DexExecutionRecord> {
    let input = exec.input.amount.value();
    let output = exec.output.amount.value();
    if input == 0 || output == 0 {
        return None;
    }
    let price_float = (output as f64) / (input as f64);
    let mut hops_hex: Vec<String> = Vec::new();
    if let Some(trace) = exec.traces.first() {
        for v in trace {
            let h = hex::encode(v.asset_id.to_bytes());
            if hops_hex.last().map(|s| s.as_str()) != Some(h.as_str()) {
                hops_hex.push(h);
            }
        }
    }
    let asset_start_hex = hex::encode(start.to_bytes());
    let asset_end_hex = hex::encode(end.to_bytes());
    if hops_hex.is_empty() {
        hops_hex.push(asset_start_hex.clone());
        hops_hex.push(asset_end_hex.clone());
    }
    let direct = hops_hex.len() <= 2;
    Some(DexExecutionRecord {
        height,
        time_ms,
        asset_start_hex,
        asset_end_hex,
        input: input.to_string(),
        output: output.to_string(),
        output_f64: output as f64,
        price_float,
        hops_hex,
        direct,
    })
}

fn tendermint_time_to_ms(t: Time) -> u64 {
    t.duration_since(Time::unix_epoch())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn scan_dex_executions_prefix(
    snap: &cnidarium::Snapshot,
    prefix: &str,
    tip_height: u64,
    slot_ms: u64,
    fixed_time_ms: Option<u64>,
    min_height_exclusive: u64,
) -> Vec<DexExecutionRecord> {
    use futures::StreamExt as _;
    use penumbra_sdk_proto::StateReadProto as _;
    let now_ms = now_unix_ms();
    let mut ts_cache: HashMap<u64, u64> = HashMap::new();
    let mut out = Vec::new();
    let mut s = snap.nonverifiable_prefix::<penumbra_sdk_dex::SwapExecution>(prefix.as_bytes());
    while let Some(item) = s.next().await {
        let Ok((key_bytes, exec)) = item else { continue };
        let Ok(key) = std::str::from_utf8(&key_bytes) else { continue };
        let mut parts = key.split('/');
        if parts.next() != Some("dex") || parts.next() != Some("swap_execution") {
            continue;
        }
        let (Some(h_s), Some(a1_s), Some(a2_s)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let Ok(height) = h_s.parse::<u64>() else { continue };
        if min_height_exclusive > 0 && height <= min_height_exclusive {
            continue;
        }
        let (Ok(a1), Ok(a2)) = (
            a1_s.parse::<penumbra_sdk_asset::asset::Id>(),
            a2_s.parse::<penumbra_sdk_asset::asset::Id>(),
        ) else {
            continue;
        };
        let time_ms = if let Some(t) = fixed_time_ms {
            t
        } else if let Some(&cached) = ts_cache.get(&height) {
            cached
        } else {
            let fetched = snap
                .get_block_timestamp(height)
                .await
                .ok()
                .map(tendermint_time_to_ms)
                .filter(|&ms| ms > 0)
                .unwrap_or_else(|| {
                    now_ms.saturating_sub(tip_height.saturating_sub(height).saturating_mul(slot_ms.max(2000)))
                });
            ts_cache.insert(height, fetched);
            fetched
        };
        if let Some(rec) = extract_execution_record(height, time_ms, a1, a2, &exec) {
            out.push(rec);
        }
    }
    out
}

#[derive(Debug, serde::Deserialize)]
struct DexExecutionsQuery {
    base_id: Option<String>,
    quote_id: Option<String>,
    height: Option<u64>,
    limit: Option<usize>,
}

#[derive(Debug, serde::Deserialize)]
struct DexCandlesQuery {
    base_id: String,
    quote_id: String,
    window: String,
    limit: Option<usize>,
}

#[derive(Debug, serde::Deserialize)]
struct DexPairsQuery {
    limit: Option<usize>,
}

async fn handle_dex_executions(
    State(st): State<PqHttpState>,
    Query(q): Query<DexExecutionsQuery>,
) -> std::result::Result<Json<Vec<DexExecutionRecord>>, StatusCode> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let base = q.base_id.as_deref().map(|s| s.trim().to_ascii_lowercase());
    let quote = q.quote_id.as_deref().map(|s| s.trim().to_ascii_lowercase());
    let guard = st.dex_candles.read().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(guard.query_executions(
        base.as_deref(),
        quote.as_deref(),
        q.height,
        limit,
    )))
}

async fn handle_dex_candles(
    State(st): State<PqHttpState>,
    Query(q): Query<DexCandlesQuery>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let base = q.base_id.trim().to_ascii_lowercase();
    let quote = q.quote_id.trim().to_ascii_lowercase();
    let guard = st
        .dex_candles
        .read()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "dex candles lock poisoned".to_string()))?;
    let (forward, reverse) = guard
        .query_candles(&base, &quote, &q.window, limit)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("unsupported window '{}'", q.window)))?;
    Ok(Json(serde_json::json!({
        "forward": forward,
        "reverse": reverse,
    })))
}

async fn handle_dex_pairs(
    State(st): State<PqHttpState>,
    Query(q): Query<DexPairsQuery>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let limit = q.limit.unwrap_or(30).clamp(1, 200);
    let guard = st.dex_candles.read().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (window, pairs) = guard.query_pairs(now_unix_ms(), limit);
    Ok(Json(serde_json::json!({ "window": window, "pairs": pairs })))
}

async fn handle_dex_archive(
    State(st): State<PqHttpState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    let (bytes, last_height, total_candles) = {
        let guard = st.dex_candles.read().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let bytes = guard
            .to_archive_bytes()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        (bytes, guard.last_indexed_height, guard.total_candles())
    };
    Ok((
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
            (
                header::HeaderName::from_static("x-dex-last-height"),
                HeaderValue::from_str(&last_height.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            ),
            (
                header::HeaderName::from_static("x-dex-total-candles"),
                HeaderValue::from_str(&total_candles.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            ),
        ],
        bytes,
    ))
}

#[derive(Clone)]
struct PqHttpState {
    bridge: Arc<Mutex<PqBridgeState>>,
    dex_candles: Arc<RwLock<DexCandleStore>>,
    preverify_cache: Arc<Mutex<PreverifyCache>>,
    faucet_limiter: Arc<SlidingWindowLimiter>,
    submit_tx_limiter: Arc<SlidingWindowLimiter>,
    public_mutation_limiter: Arc<SlidingWindowLimiter>,
    flyclient_limiter: Arc<SlidingWindowLimiter>,
    zcash_vault: Option<Arc<Mutex<crate::zcash_scanner::ZcashVaultRuntime>>>,
    zcash_intents: Arc<Mutex<crate::zcash_intent_light_client::ZcashIntentEscrow>>,
    custody_rpc_url: Option<String>,
    custody_rpc_token: Option<String>,
    replicated_handle: Option<penumbra_consensus_simplex::ReplicatedConsensusHandle>,
    observer_bootstrap_url: Option<String>,
    pq_submit: mpsc::UnboundedSender<PendingPqTx>,
    v1_submit: mpsc::UnboundedSender<(Vec<u8>, Option<oneshot::Sender<Result<(), String>>>)>,
    faucet_submit: mpsc::UnboundedSender<PendingFaucetMint>,
    ibc_relay_submit: mpsc::UnboundedSender<PendingIbcRelay>,
    dex_mm_close_submit: mpsc::UnboundedSender<PendingDexMmClose>,
    is_replicated_p2p: bool,
    mainnet_mode: bool,
    external_custody_only: bool,
    admin_token: Option<String>,
}

use crate::rpc_security::{load_admin_token_from_env, require_privileged_caller, validate_admin_bind};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn make_begin_block(
    chain_id: &str,
    height: u64,
    timestamp_ms: u64,
    app_hash: [u8; 32],
    v1_votes: &[tendermint::abci::types::VoteInfo],
) -> Result<request::BeginBlock> {
    let time = Time::from_unix_timestamp(
        (timestamp_ms / 1000) as i64,
        ((timestamp_ms % 1000) * 1_000_000) as u32,
    )
    .map_err(|e| anyhow!("invalid timestamp: {e}"))?;
    let mut header_hash = [0u8; 32];
    let mut h = Sha256::new();
    h.update(b"penumbra2-simplex-block");
    h.update(height.to_le_bytes());
    h.update(app_hash);
    header_hash.copy_from_slice(&h.finalize());

    Ok(request::BeginBlock {
        hash: Hash::Sha256(header_hash),
        header: Header {
            version: Version { block: 11, app: 0 },
            chain_id: chain_id.parse().map_err(|e| anyhow!("invalid chain_id: {e}"))?,
            height: height.try_into().map_err(|e| anyhow!("invalid height: {e}"))?,
            time,
            last_block_id: None,
            last_commit_hash: None,
            data_hash: None,
            validators_hash: Hash::Sha256([1u8; 32]),
            next_validators_hash: Hash::Sha256([1u8; 32]),
            consensus_hash: Hash::Sha256([2u8; 32]),
            app_hash: app_hash
                .to_vec()
                .try_into()
                .map_err(|e| anyhow!("invalid app_hash: {e}"))?,
            last_results_hash: None,
            evidence_hash: None,
            proposer_address: account::Id::new([0u8; 20]),
        },
        // The simplex quorum finalized the previous block. penumbra-1 counts uptime from these
        // votes, so its genesis validators (one per simplex validator) are reported as having
        // signed; without this they would be jailed for downtime.
        last_commit_info: CommitInfo {
            round: 0u16.into(),
            votes: v1_votes.to_vec(),
        },
        byzantine_validators: vec![],
    })
}

/// penumbra-1 genesis validators of a simplex chain, one per simplex validator.
///
/// penumbra-1 governance only passes proposals with validator votes, so a simplex chain needs
/// v1 validators. Their spend keys are generated on first start and kept in
/// `<home>/v1-validators/validator-<i>.seed` (BIP-39 phrase, account 0): the identity and
/// governance key is the wallet's spend verification key, as `pcli validator` expects, so
/// `pcli init soft-kms import-phrase` with that phrase can `pcli validator vote cast`.
struct V1GenesisValidator {
    validator: penumbra_sdk_stake::validator::Validator,
    address: SdkAddress,
}

/// Self-delegated stake of each v1 genesis validator (1M UM).
const V1_VALIDATOR_STAKE: u128 = 1_000_000 * 1_000_000;
/// UM each v1 genesis validator wallet holds for vote transaction fees (1k UM).
const V1_VALIDATOR_FEE_UM: u128 = 1_000 * 1_000_000;

fn v1_validator_dir(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("v1-validators")
}

/// Load the v1 validator keys from `data_dir`, creating them when `create` is set.
fn load_v1_validators(data_dir: &std::path::Path, n: usize, create: bool) -> Result<Vec<V1GenesisValidator>> {
    use penumbra_sdk_keys::keys::{Bip44Path, SeedPhrase, SpendKey};
    use penumbra_sdk_stake::{FundingStreams, GovernanceKey, IdentityKey};
    let dir = v1_validator_dir(data_dir);
    if !dir.exists() {
        if !create {
            return Ok(Vec::new());
        }
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        for i in 0..n {
            let path = dir.join(format!("validator-{i}.seed"));
            atomic_write_fsync_mode(
                &path,
                SeedPhrase::generate(OsRng).to_string().as_bytes(),
                true,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    let mut out = Vec::new();
    for i in 0..n {
        let path = dir.join(format!("validator-{i}.seed"));
        #[cfg(unix)]
        if path.exists() {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .with_context(|| format!("stat {}", path.display()))?
                .permissions()
                .mode();
            if (mode & 0o077) != 0 {
                anyhow::bail!(
                    "validator seed file {} has insecure permissions {:04o}; expected 0600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        let phrase: SeedPhrase = std::fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))?
            .trim()
            .parse()
            .with_context(|| format!("parse {}", path.display()))?;
        let sk = SpendKey::from_seed_phrase_bip44(phrase.clone(), &Bip44Path::new(0));
        let fvk = sk.full_viewing_key();
        let vk = fvk.spend_verification_key().clone();
        // simplex does the consensus signing; the v1 consensus key only names the validator in
        // `last_commit_info`, derived from the phrase so it is stable across restarts
        let mut h = Sha256::new();
        h.update(b"penumbra2-simplex-v1-consensus-key");
        h.update(phrase.to_string().as_bytes());
        let seed: [u8; 32] = h.finalize().into();
        let cons = ed25519_consensus::SigningKey::from(seed).verification_key();
        let consensus_key = tendermint::PublicKey::from_raw_ed25519(cons.as_bytes())
            .ok_or_else(|| anyhow!("bad ed25519 consensus key"))?;
        let validator = penumbra_sdk_stake::validator::Validator {
            identity_key: IdentityKey(vk.into()),
            governance_key: GovernanceKey(vk),
            consensus_key,
            name: format!("simplex-validator-{i}"),
            website: String::new(),
            description: format!("penumbra-1 identity of simplex validator {i}"),
            enabled: true,
            funding_streams: FundingStreams::default(),
            sequence_number: 0,
        };
        out.push(V1GenesisValidator { validator, address: fvk.payment_address(0u32.into()).0 });
    }
    Ok(out)
}

/// Derive deterministic public Penumbra v1 genesis validator descriptors solely from `chain_id`
/// and the shared public `ValidatorIdentity` list (ZERO private validator keys shared across peers).
/// Guarantees bit-for-bit identical v1 `GenesisContent` and genesis Cnidarium JMT `app_hash` across
/// all independent validator processes in a multi-process P2P cluster.
fn load_deterministic_v1_validators(
    chain_id: &str,
    public_ids: &[ValidatorIdentity],
) -> Result<Vec<V1GenesisValidator>> {
    use penumbra_sdk_keys::keys::{Bip44Path, SeedPhrase, SpendKey};
    use penumbra_sdk_stake::{FundingStreams, GovernanceKey, IdentityKey};

    let mut out = Vec::with_capacity(public_ids.len());
    for id in public_ids {
        let mut pre = Vec::with_capacity(chain_id.len() + 40);
        pre.extend_from_slice(chain_id.as_bytes());
        pre.extend_from_slice(&(id.index as u64).to_le_bytes());
        pre.extend_from_slice(&id.validator_id);
        pre.extend_from_slice(&id.epoch_root);
        let rng_seed = blake3_hash(b"penumbra2-v1-genesis-val-rng-v1", &pre);
        let mut rng = ChaCha20Rng::from_seed(rng_seed);
        let phrase = SeedPhrase::generate(&mut rng);
        let sk = SpendKey::from_seed_phrase_bip44(phrase, &Bip44Path::new(0));
        let fvk = sk.full_viewing_key();
        let vk = fvk.spend_verification_key().clone();
        let cons_seed = blake3_hash(b"penumbra2-v1-genesis-cons-key-v1", &pre);
        let cons = ed25519_consensus::SigningKey::from(cons_seed).verification_key();
        let consensus_key = tendermint::PublicKey::from_raw_ed25519(cons.as_bytes())
            .ok_or_else(|| anyhow!("bad deterministic ed25519 consensus key"))?;
        let validator = penumbra_sdk_stake::validator::Validator {
            identity_key: IdentityKey(vk.into()),
            governance_key: GovernanceKey(vk),
            consensus_key,
            name: format!("simplex-validator-{}", id.index),
            website: String::new(),
            description: format!("penumbra-1 identity of replicated simplex validator {}", id.index),
            enabled: true,
            funding_streams: FundingStreams::default(),
            sequence_number: 0,
        };
        out.push(V1GenesisValidator {
            validator,
            address: fvk.payment_address(0u32.into()).0,
        });
    }
    Ok(out)
}

/// `last_commit_info` votes for the v1 validators: every one signed.
fn v1_commit_votes(vals: &[V1GenesisValidator]) -> Vec<tendermint::abci::types::VoteInfo> {
    use tendermint::abci::types::{BlockSignatureInfo, Validator, VoteInfo};
    vals.iter()
        .map(|v| VoteInfo {
            validator: Validator {
                address: account::Id::from(v.validator.consensus_key).as_bytes().try_into().expect("20-byte address"),
                power: tendermint::vote::Power::from(1u8),
            },
            sig_info: BlockSignatureInfo::Flag(tendermint::block::BlockIdFlag::Commit),
        })
        .collect()
}

/// Seed DEX realistic multi-level DEX orderbooks (`UM/USDC`, `TAZ/USDC`, `BTC.test/USDC`, `TAZ/ETH.sep`)
/// directly into `penumbra_sdk_dex` so Veil `/trade`, `/api/book/v2`, and `SimulateTrade`
/// immediately display live concentrated liquidity!
async fn seed_initial_dex_liquidity(
    app: &mut App,
    chain_id: &str,
    deterministic: bool,
) -> Result<()> {
    let mut det_rng = ChaCha20Rng::from_seed(blake3_hash(
        b"penumbra2-genesis-dex-liquidity-v1",
        chain_id.as_bytes(),
    ));
    let mut next_pos = |pair: DirectedTradingPair,
                        fee: u32,
                        p: u128,
                        q: u128,
                        r1: u128,
                        r2: u128| {
        let reserves = Reserves {
            r1: Amount::from(r1),
            r2: Amount::from(r2),
        };
        if deterministic {
            Position::new(&mut det_rng, pair, fee, Amount::from(p), Amount::from(q), reserves)
        } else {
            Position::new(OsRng, pair, fee, Amount::from(p), Amount::from(q), reserves)
        }
    };
    let um = REGISTRY
        .parse_denom("upenumbra")
        .ok_or_else(|| anyhow!("failed to parse upenumbra"))?;
    let usdc = REGISTRY
        .parse_denom(NOBLE_USDC_DENOM)
        .ok_or_else(|| anyhow!("failed to parse NOBLE_USDC_DENOM"))?;
    let taz = REGISTRY
        .parse_denom("TAZ")
        .ok_or_else(|| anyhow!("failed to parse TAZ"))?;
    let btc_test = REGISTRY
        .parse_denom("BTC.test")
        .ok_or_else(|| anyhow!("failed to parse BTC.test"))?;

    app.register_asset_denom(&um).await;
    app.register_asset_denom(&usdc).await;
    app.register_asset_denom(&taz).await;
    app.register_asset_denom(&btc_test).await;

    let mut count = 0usize;

    // 1. UM / USDC wide backstop (6 dec each, base ~$1.00): bids $0.80..$0.44, asks $1.20..$1.65
    let um_to_usdc = DirectedTradingPair::new(um.id(), usdc.id());
    for i in 0..10u128 {
        let bid_cents = 80 - i * 4;
        let bid = next_pos(um_to_usdc, 15, bid_cents, 100, 0, (5_000 + i * 2_000) * 1_000_000);
        app.seed_dex_position(bid).await?;

        let ask_cents = 120 + i * 5;
        let ask = next_pos(um_to_usdc, 15, ask_cents, 100, (5_000 + i * 2_000) * 1_000_000, 0);
        app.seed_dex_position(ask).await?;
        count += 2;
    }

    // 2. TAZ / USDC wide backstop (8-dec TAZ vs 6-dec USDC, base ~$22): bids $19..$16, asks $25..$28
    let taz_to_usdc = DirectedTradingPair::new(taz.id(), usdc.id());
    for i in 0..4u128 {
        let bid = next_pos(taz_to_usdc, 20, 19 - i, 100, 0, 10_000 * 1_000_000);
        app.seed_dex_position(bid).await?;
        let ask = next_pos(taz_to_usdc, 20, 25 + i, 100, 400 * 100_000_000, 0);
        app.seed_dex_position(ask).await?;
        count += 2;
    }

    // 3. BTC.test / USDC wide backstop (8-dec BTC.test vs 6-dec USDC, base ~$35): bids $30..$24, asks $40..$46
    let btc_to_usdc = DirectedTradingPair::new(btc_test.id(), usdc.id());
    for i in 0..4u128 {
        let bid = next_pos(btc_to_usdc, 20, 30 - i * 2, 100, 0, 12_000 * 1_000_000);
        app.seed_dex_position(bid).await?;
        let ask = next_pos(btc_to_usdc, 20, 40 + i * 2, 100, 300 * 100_000_000, 0);
        app.seed_dex_position(ask).await?;
        count += 2;
    }

    tracing::info!(
        positions = count,
        "seeded concentrated DEX liquidity positions (UM/USDC, TAZ/USDC, BTC.test/USDC)"
    );
    let _ = ensure_evm_bridge_dex_liquidity(app, None, chain_id, deterministic).await?;
    Ok(())
}

/// Idempotently register bridged EVM assets (`INJ.test`, `PAS`, `ETH.sep`, `ETH.base-sep`,
/// `ETH.arb-sep`, `BNB.test`) and seed wide testnet-scarcity `ASSET/USDC` backstop orderbooks
/// (plus thin 10-bps 1:1 parity pools `ETH.base-sep/ETH.sep` & `ETH.arb-sep/ETH.sep`) when absent.
async fn ensure_evm_bridge_dex_liquidity(
    app: &mut App,
    snap: Option<&cnidarium::Snapshot>,
    chain_id: &str,
    deterministic: bool,
) -> Result<usize> {
    use penumbra_sdk_shielded_pool::component::AssetRegistryRead as _;

    let Some(usdc) = REGISTRY.parse_denom(NOBLE_USDC_DENOM) else {
        return Ok(0);
    };
    app.register_asset_denom(&usdc).await;

    let mut det_rng = ChaCha20Rng::from_seed(blake3_hash(
        b"penumbra2-evm-bridge-dex-liquidity-v1",
        chain_id.as_bytes(),
    ));
    let mut next_pos = |pair: DirectedTradingPair,
                        fee: u32,
                        p: u128,
                        q: u128,
                        r1: u128,
                        r2: u128| {
        let reserves = Reserves {
            r1: Amount::from(r1),
            r2: Amount::from(r2),
        };
        if deterministic {
            Position::new(&mut det_rng, pair, fee, Amount::from(p), Amount::from(q), reserves)
        } else {
            Position::new(OsRng, pair, fee, Amount::from(p), Amount::from(q), reserves)
        }
    };

    // Wide testnet-scarcity backstops (BNB.test #1 > ETH.sep #2 > BTC.test #3 > TAZ #4 > INJ.test #5 > UM #6 > PAS #7).
    // (symbol, bid_top_cents, bid_step_cents, ask_base_cents, ask_step_cents, base_reserve_units, quote_reserve_usdc)
    let specs: [(&str, u128, u128, u128, u128, u128, u128); 4] = [
        ("INJ.test", 650, 40, 2_200, 100, 600 * 1_000_000, 8_000 * 1_000_000),
        ("PAS", 18, 2, 75, 5, 15_000 * 1_000_000, 5_000 * 1_000_000),
        ("ETH.sep", 4_800, 300, 16_000, 500, 120 * 1_000_000, 12_000 * 1_000_000),
        ("BNB.test", 15_500, 1_000, 46_000, 2_000, 50 * 1_000_000, 15_000 * 1_000_000),
    ];

    let mut count = 0usize;
    let mut eth_newly_registered = false;
    for (sym, bid_top, bid_step, ask_base, ask_step, r_base, r_quote) in specs {
        let Some(meta) = REGISTRY.parse_denom(sym) else {
            continue;
        };
        if let Some(s) = snap {
            if s.denom_metadata_by_asset(&meta.id()).await.is_some() {
                continue;
            }
        }
        if sym == "ETH.sep" {
            eth_newly_registered = true;
        }
        app.register_asset_denom(&meta).await;
        let pair = DirectedTradingPair::new(meta.id(), usdc.id());
        for i in 0..4u128 {
            let bid = next_pos(pair, 20, bid_top - i * bid_step, 100, 0, r_quote);
            app.seed_dex_position(bid).await?;
            let ask = next_pos(pair, 20, ask_base + i * ask_step, 100, r_base, 0);
            app.seed_dex_position(ask).await?;
            count += 2;
        }
    }

    // Seed wide TAZ/ETH.sep backstop book and 10-bps 1:1 parity pools for Base/Arbitrum Sepolia ETH.
    if eth_newly_registered {
        if let Some(eth_sep) = REGISTRY.parse_denom("ETH.sep") {
            app.register_asset_denom(&eth_sep).await;
            if let Some(taz) = REGISTRY.parse_denom("TAZ") {
                app.register_asset_denom(&taz).await;
                let taz_to_eth = DirectedTradingPair::new(taz.id(), eth_sep.id());
                for i in 0..4u128 {
                    let bid_p = 150_000 - i * 10_000; // 0.150, 0.140, 0.130, 0.120 ETH.sep/TAZ
                    let bid = next_pos(taz_to_eth, 25, bid_p, 100_000_000, 0, 15 * 1_000_000);
                    app.seed_dex_position(bid).await?;
                    let ask_p = 420_000 + i * 20_000; // 0.420, 0.440, 0.460, 0.480 ETH.sep/TAZ
                    let ask = next_pos(taz_to_eth, 25, ask_p, 100_000_000, 40 * 100_000_000, 0);
                    app.seed_dex_position(ask).await?;
                    count += 2;
                }
                tracing::info!("seeded wide TAZ/ETH.sep backstop DEX liquidity (0.120..0.150 / 0.420..0.480)");
            }
            for l2_sym in ["ETH.base-sep", "ETH.arb-sep"] {
                if let Some(l2_eth) = REGISTRY.parse_denom(l2_sym) {
                    app.register_asset_denom(&l2_eth).await;
                    let pair = DirectedTradingPair::new(l2_eth.id(), eth_sep.id());
                    let bid = next_pos(pair, 10, 999, 1_000, 0, 50 * 1_000_000);
                    let ask = next_pos(pair, 10, 1_001, 1_000, 50 * 1_000_000, 0);
                    app.seed_dex_position(bid).await?;
                    app.seed_dex_position(ask).await?;
                    count += 2;
                }
            }
        }
    }

    if count > 0 {
        tracing::info!(
            positions = count,
            "seeded EVM bridge DEX liquidity positions (INJ.test/USDC, PAS/USDC, ETH.sep/USDC, BNB.test/USDC, TAZ/ETH.sep, ETH.base-sep/ETH.sep, ETH.arb-sep/ETH.sep)"
        );
    }
    Ok(count)
}

/// Map `penumbra-2` BLAKE3 asset IDs onto real Penumbra SDK `asset::Id`s for DEX swap routing.
fn map_pq_asset_to_sdk_id(pq_asset: &Hash32) -> Option<penumbra_sdk_asset::asset::Id> {
    if *pq_asset == asset_id_from_denom("upenumbra") {
        REGISTRY.parse_denom("upenumbra").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("USDC")
        || *pq_asset == asset_id_from_denom(NOBLE_USDC_DENOM)
    {
        REGISTRY.parse_denom(NOBLE_USDC_DENOM).map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("TAZ")
        || *pq_asset == asset_id_from_denom("opZEC")
        || *pq_asset == asset_id_from_denom("pZEC")
    {
        REGISTRY.parse_denom("TAZ").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("BTC.test")
        || *pq_asset == asset_id_from_denom("pBTC")
    {
        REGISTRY.parse_denom("BTC.test").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("INJ.test")
        || *pq_asset == asset_id_from_denom("INJ")
    {
        REGISTRY.parse_denom("INJ.test").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("PAS") {
        REGISTRY.parse_denom("PAS").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("ETH.sep")
        || *pq_asset == asset_id_from_denom("ETH")
    {
        REGISTRY.parse_denom("ETH.sep").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("ETH.base-sep") {
        REGISTRY.parse_denom("ETH.base-sep").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("ETH.arb-sep") {
        REGISTRY.parse_denom("ETH.arb-sep").map(|m| m.id())
    } else if *pq_asset == asset_id_from_denom("BNB.test")
        || *pq_asset == asset_id_from_denom("BNB")
    {
        REGISTRY.parse_denom("BNB.test").map(|m| m.id())
    } else {
        None
    }
}

/// Map Penumbra SDK `asset::Id`s back onto canonical `penumbra-2` PQ denom strings.
fn map_sdk_id_to_pq_denom(sdk_id: &penumbra_sdk_asset::asset::Id) -> Option<&'static str> {
    if REGISTRY.parse_denom("upenumbra").map(|m| m.id()) == Some(*sdk_id) {
        Some("upenumbra")
    } else if REGISTRY.parse_denom(NOBLE_USDC_DENOM).map(|m| m.id()) == Some(*sdk_id) {
        Some("USDC")
    } else if REGISTRY.parse_denom("TAZ").map(|m| m.id()) == Some(*sdk_id) {
        Some("TAZ")
    } else if REGISTRY.parse_denom("BTC.test").map(|m| m.id()) == Some(*sdk_id) {
        Some("BTC.test")
    } else if REGISTRY.parse_denom("INJ.test").map(|m| m.id()) == Some(*sdk_id) {
        Some("INJ.test")
    } else if REGISTRY.parse_denom("PAS").map(|m| m.id()) == Some(*sdk_id) {
        Some("PAS")
    } else if REGISTRY.parse_denom("ETH.sep").map(|m| m.id()) == Some(*sdk_id) {
        Some("ETH.sep")
    } else if REGISTRY.parse_denom("ETH.base-sep").map(|m| m.id()) == Some(*sdk_id) {
        Some("ETH.base-sep")
    } else if REGISTRY.parse_denom("ETH.arb-sep").map(|m| m.id()) == Some(*sdk_id) {
        Some("ETH.arb-sep")
    } else if REGISTRY.parse_denom("BNB.test").map(|m| m.id()) == Some(*sdk_id) {
        Some("BNB.test")
    } else {
        None
    }
}

async fn handle_pq_notes(
    State(st): State<PqHttpState>,
    axum::extract::Query(q): axum::extract::Query<PqNotesQuery>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let lim = q.limit.unwrap_or(200).min(1000);
    let notes: Vec<PqEncryptedNoteEntry> = g
        .encrypted_notes
        .iter()
        .filter(|e| e.position >= q.since)
        .take(lim)
        .cloned()
        .collect();
    Ok(Json(serde_json::json!({
        "height": g.height,
        "note_count": g.pool.state_tree.len(),
        "pq_pool_state_root": hex::encode(g.pool.state_commitment()),
        "notes": notes,
    })))
}

#[derive(Debug, serde::Deserialize)]
struct ConsensusBlocksQuery {
    #[serde(default)]
    from: u64,
    limit: Option<usize>,
}

const MAX_OBSERVER_ARCHIVE_BLOCKS: usize = 512;

fn record_archived_block_dto(
    map: &mut BTreeMap<u64, crate::simplex_join::ArchivedBlockDto>,
    dto: crate::simplex_join::ArchivedBlockDto,
) {
    map.insert(dto.header.height, dto);
    while map.len() > MAX_OBSERVER_ARCHIVE_BLOCKS {
        if let Some(&oldest) = map.keys().next() {
            map.remove(&oldest);
        } else {
            break;
        }
    }
}

fn build_validator_public_entries(
    identities: &[ValidatorIdentity],
    bonsai_pks: &[[u8; 40]],
    voting_powers: &[u64],
) -> Vec<crate::pq::ValidatorPublicEntry> {
    identities
        .iter()
        .enumerate()
        .map(|(i, id)| {
            let mut entry = if let Some(pk) = bonsai_pks.get(i) {
                crate::pq::ValidatorPublicEntry::from_identity_with_bonsai(id, pk)
            } else {
                crate::pq::ValidatorPublicEntry::from_identity(id)
            };
            if let Some(&vp) = voting_powers.get(i) {
                entry.voting_power = vp;
            }
            entry
        })
        .collect()
}

fn archived_replicated_to_dto(
    blk: penumbra_consensus_simplex::ArchivedReplicatedBlock,
    post_app_hash_hex: String,
    exec_proof: Option<(Vec<[u8; 32]>, penumbra_consensus_simplex::QmdbInclusionProof)>,
) -> crate::simplex_join::ArchivedBlockDto {
    use base64::Engine as _;
    let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let (executed_rollup_tx_hashes, executed_rollup_tx_proof) = match exec_proof {
        Some((h, p)) => (Some(h), Some(p)),
        None => (None, None),
    };
    crate::simplex_join::ArchivedBlockDto {
        header: blk.header,
        slot_time_ms: blk.slot_time_ms,
        da_mode: "replicated".to_string(),
        v1_txs_b64: blk.v1_txs.iter().map(|t| enc(t)).collect(),
        pq_txs_b64: blk.pq_txs.iter().map(|t| enc(t)).collect(),
        notarize_votes_b64: blk
            .notarize_votes
            .iter()
            .map(|(idx, v)| (*idx, enc(v)))
            .collect(),
        finalize_votes_b64: blk
            .finalize_votes
            .iter()
            .map(|(idx, v)| (*idx, enc(v)))
            .collect(),
        post_app_hash_hex,
        executed_rollup_tx_hashes,
        executed_rollup_tx_proof,
    }
}

async fn handle_network_bootstrap(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<crate::simplex_join::NetworkBootstrapInfo>, StatusCode> {
    let (chain_id, current_height, current_view, current_epoch, app_hash, hdr_digest, slot_ms, genesis_unix_ms, nullify_timeout_ms, epoch_upper_depth, zoda_cfg, active_entries) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        (
            g.chain_id.clone(),
            g.height,
            g.view,
            g.pool.nullifiers.current_epoch,
            g.last_app_hash,
            g.last_header_digest,
            g.slot_ms,
            g.genesis_unix_ms,
            g.nullify_timeout_ms,
            g.epoch_upper_depth,
            g.zoda_cfg,
            g.active_validator_entries.clone(),
        )
    };
    if let Some(ref handle) = st.replicated_handle {
        let ids = handle.current_identities();
        let pks = handle.bonsai_pks();
        let powers = handle.voting_powers();
        let validators = build_validator_public_entries(&ids, pks, &powers);
        let zcfg = handle.zoda_cfg();
        return Ok(Json(crate::simplex_join::NetworkBootstrapInfo {
            schema_version: 1,
            chain_id,
            genesis_unix_ms: handle.genesis_unix_ms(),
            slot_ms: handle.slot_ms(),
            nullify_timeout_ms: handle.nullify_timeout_ms(),
            epoch_upper_depth: handle.epoch_upper_depth(),
            zoda_k: zcfg.k,
            zoda_n: zcfg.n,
            current_height,
            current_view,
            current_epoch: handle.current_epoch(),
            latest_app_hash_hex: hex::encode(app_hash),
            latest_header_digest_hex: hex::encode(hdr_digest),
            replicated_p2p: true,
            peers: handle.peers().iter().map(|p| p.to_string()).collect(),
            validators,
            epoch_announces: handle.epoch_announces(),
        }));
    }
    Ok(Json(crate::simplex_join::NetworkBootstrapInfo {
        schema_version: 1,
        chain_id,
        genesis_unix_ms,
        slot_ms,
        nullify_timeout_ms,
        epoch_upper_depth,
        zoda_k: zoda_cfg.k,
        zoda_n: zoda_cfg.n,
        current_height,
        current_view,
        current_epoch,
        latest_app_hash_hex: hex::encode(app_hash),
        latest_header_digest_hex: hex::encode(hdr_digest),
        replicated_p2p: false,
        peers: Vec::new(),
        validators: active_entries,
        epoch_announces: Vec::new(),
    }))
}

async fn handle_consensus_blocks(
    State(st): State<PqHttpState>,
    Query(q): Query<ConsensusBlocksQuery>,
) -> std::result::Result<Json<crate::simplex_join::ConsensusBlocksResponse>, StatusCode> {
    let limit = q.limit.unwrap_or(32).clamp(1, 64);
    if let Some(ref handle) = st.replicated_handle {
        let (chain_id, latest_height, post_hashes, exec_proofs) = {
            let g = st
                .bridge
                .lock()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let ph: HashMap<u64, String> = g
                .archived_blocks
                .iter()
                .map(|(&h, b)| (h, b.post_app_hash_hex.clone()))
                .collect();
            let ep = g.rollup_exec_proofs.clone();
            (g.chain_id.clone(), g.height, ph, ep)
        };
        let (earliest, raw_blocks) = handle.archived_blocks_from(q.from, limit);
        let next_app_roots: HashMap<u64, String> = raw_blocks
            .iter()
            .filter_map(|b| {
                b.header
                    .height
                    .checked_sub(1)
                    .map(|prev_h| (prev_h, hex::encode(b.header.app_state_root)))
            })
            .collect();
        let ids = handle.current_identities();
        let pks = handle.bonsai_pks();
        let powers = handle.voting_powers();
        let validators = build_validator_public_entries(&ids, pks, &powers);
        let zcfg = handle.zoda_cfg();
        return Ok(Json(crate::simplex_join::ConsensusBlocksResponse {
            chain_id,
            latest_height,
            earliest_archived_height: earliest,
            current_epoch: handle.current_epoch(),
            zoda_k: zcfg.k,
            zoda_n: zcfg.n,
            validators,
            epoch_announces: handle.epoch_announces(),
            blocks: raw_blocks
                .into_iter()
                .map(|blk| {
                    let h = blk.header.height;
                    let ph = post_hashes
                        .get(&h)
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .or_else(|| next_app_roots.get(&h).cloned())
                        .unwrap_or_default();
                    archived_replicated_to_dto(blk, ph, exec_proofs.get(&h).cloned())
                })
                .collect(),
        }));
    }
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let earliest = g.archived_blocks.keys().next().copied().unwrap_or(0);
    let blocks: Vec<crate::simplex_join::ArchivedBlockDto> = g
        .archived_blocks
        .range(q.from..)
        .take(limit)
        .map(|(_, b)| b.clone())
        .collect();
    Ok(Json(crate::simplex_join::ConsensusBlocksResponse {
        chain_id: g.chain_id.clone(),
        latest_height: g.height,
        earliest_archived_height: earliest,
        current_epoch: g.pool.nullifiers.current_epoch,
        zoda_k: g.zoda_cfg.k,
        zoda_n: g.zoda_cfg.n,
        validators: g.active_validator_entries.clone(),
        epoch_announces: Vec::new(),
        blocks,
    }))
}

async fn handle_consensus_validators(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    if let Some(ref handle) = st.replicated_handle {
        let powers = handle.voting_powers();
        let ids = handle.identities();
        let pks = handle.bonsai_pks();
        let total_vp: u64 = powers.iter().copied().fold(0u64, |a, b| a.saturating_add(b));
        let quorum_vp = total_vp.saturating_mul(2) / 3 + 1;
        let validators: Vec<serde_json::Value> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                serde_json::json!({
                    "index": id.index,
                    "validator_id": hex::encode(id.validator_id),
                    "epoch_root": hex::encode(id.epoch_root),
                    "voting_power": powers.get(i).copied().unwrap_or(id.voting_power),
                    "bonsai_pk_hex": pks.get(i).map(hex::encode).unwrap_or_default(),
                })
            })
            .collect();
        return Ok(Json(serde_json::json!({
            "replicated_p2p": true,
            "epoch_index": handle.current_epoch(),
            "nullified_slots": handle.nullified_slots(),
            "total_voting_power": total_vp,
            "quorum_voting_power": quorum_vp,
            "validators": validators,
            "pending_epoch_schedules": handle.pending_epoch_schedules(),
        })));
    }
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (total_vp, validators): (u64, Vec<serde_json::Value>) = if !g.active_validator_entries.is_empty() {
        let total = g
            .active_validator_entries
            .iter()
            .map(|v| v.voting_power)
            .fold(0u64, |a, b| a.saturating_add(b));
        let vals = g
            .active_validator_entries
            .iter()
            .map(|v| {
                serde_json::json!({
                    "index": v.index,
                    "validator_id": v.validator_id_hex,
                    "epoch_root": v.epoch_root_hex,
                    "base_view": v.base_view,
                    "upper_depth": v.upper_depth,
                    "voting_power": v.voting_power,
                    "bonsai_pk_hex": v.bonsai_pk_hex,
                })
            })
            .collect();
        (total, vals)
    } else {
        let total: u64 = g.proxy_registry.vaults.values().map(|v| v.voting_power).sum();
        let vals = g
            .proxy_registry
            .vaults
            .values()
            .map(|v| {
                serde_json::json!({
                    "index": v.validator_index,
                    "validator_id": hex::encode(v.vault_id),
                    "voting_power": v.voting_power,
                })
            })
            .collect();
        (total, vals)
    };
    let quorum_vp = total_vp.saturating_mul(2) / 3 + 1;
    Ok(Json(serde_json::json!({
        "replicated_p2p": false,
        "epoch_index": g.pool.nullifiers.current_epoch,
        "nullified_slots": g.nullified_slots,
        "total_voting_power": total_vp,
        "quorum_voting_power": quorum_vp,
        "validators": validators,
    })))
}

async fn handle_upgrade_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({
        "app_version": g.app_version,
        "binary_app_version": penumbra_sdk_app::APP_VERSION,
        "chain_halted": g.chain_halted,
        "next_upgrade_height": g.next_upgrade_height,
        "height": g.height,
        "app_hash": hex::encode(g.last_app_hash),
        "pq_pool_notes": g.pool.state_tree.len(),
        "pq_pool_root": hex::encode(g.pool.state_commitment()),
    })))
}

async fn handle_pq_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<PqStatusResponse>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(PqStatusResponse {
        height: g.height,
        view: g.view,
        epoch: g.pool.nullifiers.current_epoch,
        validators: g.custody_info.validator_count,
        frost_threshold: g.custody_info.frost_threshold,
        zoda_k: g.zoda_cfg.k,
        zoda_n: g.zoda_cfg.n,
        anchor_root: hex::encode(g.pool.state_tree.root()),
        state_root: hex::encode(g.pool.state_root()),
        last_zoda_root: hex::encode(g.last_zoda_root),
        note_count: g.pool.state_tree.len(),
        active_nullifiers: g.pool.nullifiers.active_len(),
        pruned_nullifiers: g.pool.nullifiers.total_pruned_nullifiers,
        last_notarize_bytes: g.last_notarize_bytes,
        last_finalize_bytes: g.last_finalize_bytes,
        last_block_ms: g.last_block_ms,
        slot_ms: g.slot_ms,
        empty_block_interval_ms: g.empty_block_interval_ms,
        max_block_pq_txs: effective_max_block_pq_txs(),
        max_block_pq_bytes: effective_max_block_pq_bytes(),
        pq_epoch_blocks: effective_pq_epoch_blocks(),
        last_block_time_ms: g.last_block_time_ms,
        last_block_tx_count: g.last_block_tx_count,
        nullified_slots: g.nullified_slots,
        qmdb_root: hex::encode(g.last_app_hash),
        qmdb_log_bytes: 0,
        pending_withdrawals: g
            .pool
            .pending_frost_withdrawals
            .iter()
            .enumerate()
            .map(|(index, w)| PqWithdrawalDto {
                index,
                chain_tag: w.chain_tag.clone(),
                asset_id: hex::encode(w.asset_id),
                amount: w.amount,
                destination_addr_hash: hex::encode(w.destination_addr_hash),
                tx_effect_hash: hex::encode(w.tx_effect_hash),
            })
            .collect(),
        zcash_escrow_pk: hex::encode(g.zcash_frost.group_key_bytes()),
        bitcoin_escrow_pk: hex::encode(g.bitcoin_frost.group_key_bytes()),
        chain_id: Some(g.chain_id.clone()),
        role: Some(g.node_role.clone()),
        verified_blocks: if g.node_role == "observer" {
            Some(g.verified_blocks)
        } else {
            None
        },
    }))
}

async fn handle_pq_witness(
    State(st): State<PqHttpState>,
    Path(pos): Path<u64>,
) -> std::result::Result<Json<crate::pq::PqWitnessResponse>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let path = g.pool.state_tree.witness(pos).ok_or(StatusCode::NOT_FOUND)?;
    let path_bytes = postcard::to_allocvec(&path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(crate::pq::PqWitnessResponse {
        anchor_root: hex::encode(g.pool.state_tree.root()),
        epoch: g.pool.nullifiers.current_epoch,
        path_hex: hex::encode(path_bytes),
    }))
}

async fn handle_pq_submit_tx(
    State(st): State<PqHttpState>,
    Json(req): Json<PqSubmitTxRequest>,
) -> Json<PqSubmitTxResponse> {
    if !st.submit_tx_limiter.allow() {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some("submit_tx rate limit exceeded; retry shortly".to_string()),
            swap_output_notes: Vec::new(),
        });
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let url = format!("{}/submit_tx", upstream.trim_end_matches('/'));
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        return match client.post(&url).json(&req).send().await {
            Ok(resp) => match read_bounded_response_bytes(resp, 2 * 1024 * 1024).await {
                Ok(raw) => match serde_json::from_slice::<PqSubmitTxResponse>(&raw) {
                    Ok(parsed) => Json(parsed),
                    Err(e) => Json(PqSubmitTxResponse {
                        ok: false,
                        height: 0,
                        view: 0,
                        epoch: 0,
                        first_output_pos: 0,
                        output_count: 0,
                        block_ms: 0.0,
                        zoda_root: String::new(),
                        notarize_bytes: 0,
                        finalize_bytes: 0,
                        error: Some(format!("observer forward decode failed: {e}")),
                        swap_output_notes: Vec::new(),
                    }),
                },
                Err(e) => Json(PqSubmitTxResponse {
                    ok: false,
                    height: 0,
                    view: 0,
                    epoch: 0,
                    first_output_pos: 0,
                    output_count: 0,
                    block_ms: 0.0,
                    zoda_root: String::new(),
                    notarize_bytes: 0,
                    finalize_bytes: 0,
                    error: Some(e),
                    swap_output_notes: Vec::new(),
                }),
            },
            Err(e) => Json(PqSubmitTxResponse {
                ok: false,
                height: 0,
                view: 0,
                epoch: 0,
                first_output_pos: 0,
                output_count: 0,
                block_ms: 0.0,
                zoda_root: String::new(),
                notarize_bytes: 0,
                finalize_bytes: 0,
                error: Some("observer forward to upstream validator failed".to_string()),
                swap_output_notes: Vec::new(),
            }),
        };
    }
    let tx_bytes = match hex::decode(req.tx_hex.trim()) {
        Ok(b) => b,
        Err(e) => {
            return Json(PqSubmitTxResponse {
                ok: false,
                height: 0,
                view: 0,
                epoch: 0,
                first_output_pos: 0,
                output_count: 0,
                block_ms: 0.0,
                zoda_root: String::new(),
                notarize_bytes: 0,
                finalize_bytes: 0,
                error: Some(format!("invalid tx_hex: {e}")),
                swap_output_notes: Vec::new(),
            });
        }
    };
    if tx_bytes.len() > 512 * 1024 {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some("PQ transaction exceeds 512 KB byte cap".to_string()),
            swap_output_notes: Vec::new(),
        });
    }
    // CheckTx mempool pre-verification: spread Ligerito verification smoothly across the slot
    // and reject invalid/forged proofs at the edge before entering the mempool.
    let preverify_key = blake3_hash(b"penumbra2-pq-preverify", &tx_bytes);
    // Check canonical + active nullifiers in CheckTx before caching/gossiping!
    let tx_bytes_check = tx_bytes.clone();
    let decoded_tx = postcard::from_bytes::<PqTransaction>(&tx_bytes_check)
        .map_err(|e| format!("decode PqTransaction: {e:?}"));
    let tx = match decoded_tx {
        Ok(t) => t,
        Err(e) => {
            return Json(PqSubmitTxResponse {
                ok: false,
                height: 0,
                view: 0,
                epoch: 0,
                first_output_pos: 0,
                output_count: 0,
                block_ms: 0.0,
                zoda_root: String::new(),
                notarize_bytes: 0,
                finalize_bytes: 0,
                error: Some(e),
                swap_output_notes: Vec::new(),
            });
        }
    };
    if let Err(e) = crate::rpc_security::check_public_submit_tx_flows(&tx) {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some(e),
            swap_output_notes: Vec::new(),
        });
    }
    for flow in &tx.body.external_flows {
        if let penumbra_pq_pool::ExternalValueFlow::IbcV2EvmBurn {
            evm_chain_id,
            token_contract,
            asset_id,
            ..
        } = flow
        {
            if let Err(e) = validate_ibcv2_evm_burn_flow(*evm_chain_id, *token_contract, *asset_id) {
                return Json(PqSubmitTxResponse {
                    ok: false,
                    height: 0,
                    view: 0,
                    epoch: 0,
                    first_output_pos: 0,
                    output_count: 0,
                    block_ms: 0.0,
                    zoda_root: String::new(),
                    notarize_bytes: 0,
                    finalize_bytes: 0,
                    error: Some(e),
                    swap_output_notes: Vec::new(),
                });
            }
        }
    }
    // Check anchor & canonical nullifiers under lock WITHOUT cloning full BTreeSets.
    let (anchor_ok, nf_spent, snap_min_profile) = match st.bridge.lock() {
        Ok(g) => (
            g.pool.valid_anchors.contains(&tx.body.anchor_root),
            tx.body
                .nullifiers
                .iter()
                .any(|nf| g.pool.spent_canonical_nullifiers.contains(nf)),
            g.pool.min_security_profile,
        ),
        Err(_) => (false, false, penumbra_pq_pool::SecurityProfile::Qrom128),
    };
    if !anchor_ok {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some("unknown or expired anchor".to_string()),
            swap_output_notes: Vec::new(),
        });
    }
    if nf_spent {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some("nullifier already spent".to_string()),
            swap_output_notes: Vec::new(),
        });
    }
    let single_anchor: std::collections::BTreeSet<[u8; 32]> =
        std::iter::once(tx.body.anchor_root).collect();
    let verify_res = tokio::task::spawn_blocking(move || {
        let metrics = penumbra_pq_pool::verify_tx_independent_with_min_profile(
            &tx,
            &single_anchor,
            snap_min_profile,
            |_| false,
        )
        .map_err(|e| e.to_string())?;
        Ok::<_, String>((tx, metrics))
    })
    .await;
    match verify_res {
        Ok(Ok((tx, metrics))) => {
            if let Ok(mut cache) = st.preverify_cache.lock() {
                cache.insert(
                    preverify_key,
                    PreverifiedEntry {
                        tx,
                        metrics,
                        verified_min_profile: snap_min_profile,
                    },
                );
            }
        }
        Ok(Err(e)) => {
            return Json(PqSubmitTxResponse {
                ok: false,
                height: 0,
                view: 0,
                epoch: 0,
                first_output_pos: 0,
                output_count: 0,
                block_ms: 0.0,
                zoda_root: String::new(),
                notarize_bytes: 0,
                finalize_bytes: 0,
                error: Some(e),
                swap_output_notes: Vec::new(),
            });
        }
        Err(e) => {
            return Json(PqSubmitTxResponse {
                ok: false,
                height: 0,
                view: 0,
                epoch: 0,
                first_output_pos: 0,
                output_count: 0,
                block_ms: 0.0,
                zoda_root: String::new(),
                notarize_bytes: 0,
                finalize_bytes: 0,
                error: Some(format!("preverify join error: {e}")),
                swap_output_notes: Vec::new(),
            });
        }
    }
    let swap_recipient = if st.mainnet_mode || st.is_replicated_p2p {
        // Security fix: sidecar swap_recipient_pq_addr is NOT bound inside the ZK proof or
        // gossiped to peers; disabling in mainnet/replicated mode prevents consensus forks & theft!
        None
    } else {
        req.swap_recipient_pq_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(penumbra_pq_pool::PqAddress::from_penumbra2_string)
    };
    // Security fix: validate encrypted_memos count, per-memo size, and hex encoding.
    if let Err((_, msg)) = validate_encrypted_memos(&req.encrypted_memos) {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some(msg),
            swap_output_notes: Vec::new(),
        });
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    if st
        .pq_submit
        .send(PendingPqTx {
            tx_bytes,
            encrypted_memos: req.encrypted_memos,
            swap_recipient,
            reply: reply_tx,
        })
        .is_err()
    {
        return Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some("simplex block driver stopped".to_string()),
            swap_output_notes: Vec::new(),
        });
    }
    match tokio::time::timeout(Duration::from_secs(20), reply_rx).await {
        Ok(Ok(resp)) => Json(resp),
        _ => Json(PqSubmitTxResponse {
            ok: false,
            height: 0,
            view: 0,
            epoch: 0,
            first_output_pos: 0,
            output_count: 0,
            block_ms: 0.0,
            zoda_root: String::new(),
            notarize_bytes: 0,
            finalize_bytes: 0,
            error: Some("timed out waiting for Simplex block finality".to_string()),
            swap_output_notes: Vec::new(),
        }),
    }
}

async fn handle_pq_sign_withdrawal(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PqSignWithdrawalRequest>,
) -> std::result::Result<Json<FrostCustodySignature>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    if st.mainnet_mode || st.external_custody_only {
        return Err((
            StatusCode::FORBIDDEN,
            "in-process withdrawal signing is disabled in mainnet / external-custody mode".to_string(),
        ));
    }
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let w = g
        .pool
        .pending_frost_withdrawals
        .get(req.index)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("withdrawal #{} not found", req.index)))?;
    let signers: Vec<u32> = (1..=g.stake_allocation.threshold).collect();
    let mut msg = Vec::with_capacity(72);
    msg.extend_from_slice(&w.tx_effect_hash);
    msg.extend_from_slice(&w.destination_addr_hash);
    msg.extend_from_slice(&w.amount.to_le_bytes());

    let sig = if w.chain_tag == CustodyChain::BitcoinTaproot.tag() {
        g.bitcoin_frost
            .sign_withdrawal(&signers, &msg)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    } else {
        g.zcash_frost
            .sign_withdrawal(&signers, &msg)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    };
    Ok(Json(sig))
}

fn build_escrow_info(g: &PqBridgeState) -> EscrowInfoResponse {
    let validators = g
        .proxy_registry
        .vaults
        .values()
        .map(|v| {
            let shares = g
                .stake_allocation
                .validator_shares
                .get(&v.validator_index)
                .map(|s| s.len())
                .unwrap_or(0);
            let (nft_asset_id, scope_bits, operator_label) = match &v.active_nft {
                Some(n) => (
                    Some(hex::encode(n.nft_asset_id)),
                    n.scope.0,
                    n.operator_label.clone(),
                ),
                None => (None, 0, "revoked".to_string()),
            };
            EscrowValidatorDto {
                validator_index: v.validator_index,
                vault_id: hex::encode(v.vault_id),
                voting_power: v.voting_power,
                shares,
                consensus_key_generation: v.consensus_key_generation,
                nft_generation: v.current_generation,
                nft_asset_id,
                scope_bits,
                operator_label,
                accrued_fees_zec: v.accrued_fees_zec,
                accrued_fees_btc: v.accrued_fees_btc,
                slash_count: v.slash_history.len(),
            }
        })
        .collect();

    let max_tvl = g.security_budget.max_escrow_tvl_usd_cents() as f64 / 100.0;
    let rw_tvl = g.security_budget.risk_weighted_tvl_usd_cents() as f64 / 100.0;
    let utilization_pct = if max_tvl > 0.0 {
        (rw_tvl / max_tvl * 100.0).min(999.9)
    } else {
        0.0
    };
    let security_budget = SecurityBudgetDto {
        total_bonded_um: g.security_budget.total_bonded_um,
        um_price_usd: g.security_budget.um_price_micro_usdc as f64 / 1_000_000.0,
        bonded_um_usd: g.security_budget.bonded_um_usd_cents() as f64 / 100.0,
        slashable_67pct_usd: g.security_budget.slashable_67pct_usd_cents() as f64 / 100.0,
        max_escrow_tvl_usd: max_tvl,
        gross_escrow_tvl_usd: g.security_budget.gross_escrow_tvl_usd_cents() as f64 / 100.0,
        risk_weighted_tvl_usd: rw_tvl,
        utilization_pct,
        collateral_ratio: g.security_budget.collateral_ratio(),
        safety_ratio_x: g.security_budget.safety_ratio_bps as f64 / 10_000.0,
        nested_room_weight_x: g.security_budget.nested_room_weight_bps as f64 / 10_000.0,
        pzec_mint_seq: g.security_budget.pzec_mint_seq,
        pbtc_mint_seq: g.security_budget.pbtc_mint_seq,
        mintable_enabled: g.security_budget.mintable_enabled,
    };

    EscrowInfoResponse {
        zcash_escrow_pk: hex::encode(g.zcash_frost.group_key_bytes()),
        zcash_network: String::new(),
        zcash_unified_address: String::new(),
        zcash_ufvk: String::new(),
        zcash_scanned_height: 0,
        zcash_tip_height: 0,
        zcash_scanner_connected: false,
        bitcoin_p2tr_spk: g.bitcoin_frost.taproot_p2tr_script_pubkey_hex(),
        zcash_quantum_recoverable: g.zcash_frost.is_quantum_recoverable(),
        zcash_qr_commitment: g
            .zcash_frost
            .qr_metadata
            .as_ref()
            .map(|m| hex::encode(m.qr_commitment)),
        bitcoin_quantum_recoverable: g.bitcoin_frost.is_quantum_recoverable(),
        bitcoin_pq_tapleaf_root: g
            .bitcoin_frost
            .pq_tapleaf
            .as_ref()
            .map(|l| hex::encode(l.tapleaf_merkle_root)),
        total_shares: g.stake_allocation.total_shares,
        threshold: g.stake_allocation.threshold,
        epoch: g.pool.nullifiers.current_epoch,
        security_budget,
        validators,
        rooms: g.room_records.values().cloned().collect(),
        deposits: g.deposits.clone(),
        withdrawals: g.withdrawals.clone(),
    }
}

async fn handle_escrow_info(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<EscrowInfoResponse>, StatusCode> {
    let mut info = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        build_escrow_info(&g)
    };
    if let Some(ref vault_arc) = st.zcash_vault {
        if let Ok(zv) = vault_arc.lock() {
            info.zcash_network = zv.network_label.clone();
            info.zcash_unified_address = zv.default_ua.clone();
            info.zcash_ufvk = zv.ufvk.clone();
            info.zcash_scanned_height = zv.last_scanned_height;
            info.zcash_tip_height = zv.tip_height;
            info.zcash_scanner_connected = zv.scanner_connected;
        }
    } else if let Some(ref base_url) = st.custody_rpc_url {
        let probe_url = format!("{}/info", base_url.trim_end_matches('/'));
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build();
        let mut connected = false;
        if let Ok(http) = client {
            let mut req = http.get(&probe_url);
            if let Some(ref tok) = st.custody_rpc_token {
                req = req.bearer_auth(tok);
            }
            if let Ok(resp) = req.send().await {
                if resp.status().is_success() {
                    if let Ok(raw) = read_bounded_response_bytes(resp, 2 * 1024 * 1024).await {
                        if let Ok(dto) = serde_json::from_slice::<crate::custody_daemon::CoordinatorInfoDto>(&raw) {
                            info.zcash_network = format!(
                                "external-threshold-custody ({}, {}/{} signers, t={})",
                                dto.backend, dto.online_signers, dto.total_signers, dto.threshold
                            );
                            info.zcash_unified_address = dto.unified_address;
                            info.zcash_scanner_connected = dto.quorum_ready;
                            connected = true;
                        }
                    }
                }
            }
        }
        if !connected {
            tracing::warn!(custody_url = %base_url, "external threshold custody unreachable");
            info.zcash_network = "external-threshold-custody (unreachable)".to_string();
            info.zcash_scanner_connected = false;
        }
    } else {
        info.zcash_network = "external-threshold-custody (in-process sk disabled)".to_string();
        info.zcash_scanner_connected = false;
    }
    Ok(Json(info))
}

async fn handle_escrow_zcash_address(
    State(st): State<PqHttpState>,
    axum::extract::Query(q): axum::extract::Query<ZcashAddressQuery>,
) -> std::result::Result<Json<crate::zcash_scanner::ZcashUserAddressInfo>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for zcash-address".to_string(),
        ));
    }
    if let Some(ref vault_arc) = st.zcash_vault {
        let mut zv = vault_arc
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "zcash vault lock poisoned".to_string()))?;
        let info = zv
            .get_or_register_user_address(&q.recipient)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        return Ok(Json(info));
    }
    let Some(ref base_url) = st.custody_rpc_url else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "in-process single-key Zcash custody is disabled in mainnet/replicated-P2P mode; use external threshold custody".to_string(),
        ));
    };
    let recipient = q.recipient.trim();
    if recipient.is_empty() || recipient.len() > 256 {
        return Err((StatusCode::BAD_REQUEST, "invalid recipient".to_string()));
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("http client: {e}")))?;
    let mut url = reqwest::Url::parse(&format!(
        "{}/deposit-address",
        base_url.trim_end_matches('/')
    ))
    .map_err(|e| (StatusCode::BAD_GATEWAY, format!("invalid custody url: {e}")))?;
    url.query_pairs_mut().append_pair("recipient", recipient);
    let mut req = http.get(url);
    if let Some(ref tok) = st.custody_rpc_token {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.map_err(|e| {
        tracing::warn!(error = %e, "external threshold custody unreachable");
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "external threshold custody unreachable".to_string(),
        )
    })?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body_bytes = read_bounded_response_bytes(resp, 64 * 1024).await.unwrap_or_default();
        tracing::warn!(status = %code, body = %String::from_utf8_lossy(&body_bytes), "custody returned error");
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("external threshold custody returned HTTP {code}"),
        ));
    }
    let raw = read_bounded_response_bytes(resp, 2 * 1024 * 1024)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let dto: crate::custody_daemon::CoordinatorDepositAddressDto = serde_json::from_slice(&raw)
        .map_err(|e| {
            tracing::warn!(error = %e, "invalid custody JSON");
            (
                StatusCode::BAD_GATEWAY,
                "invalid external threshold custody response".to_string(),
            )
        })?;
    if dto.zcash_unified_address.trim().is_empty() || dto.verified_signers < dto.threshold {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "external threshold custody failed quorum verification".to_string(),
        ));
    }
    let is_testnet =
        !(dto.network.eq_ignore_ascii_case("main") || dto.network.eq_ignore_ascii_case("mainnet"));
    let zip321_uri = format!("zcash:{}", dto.zcash_unified_address);
    Ok(Json(crate::zcash_scanner::ZcashUserAddressInfo {
        network: format!("external-{} ({})", dto.backend, dto.network),
        is_testnet,
        asset_in: if is_testnet { "TAZ".to_string() } else { "ZEC".to_string() },
        asset_out: if is_testnet { "TAZ".to_string() } else { "ZEC".to_string() },
        recipient_pq_addr: recipient.to_string(),
        unified_address: dto.zcash_unified_address,
        zip321_uri,
        diversifier_index: 0,
        zcash_scanned_height: 0,
        zcash_tip_height: 0,
        scanner_connected: true,
        last_error: None,
        minted_notes: Vec::new(),
    }))
}

/// Allocate a strictly monotonic WOTS+C proxy view (NEVER wraps `% 32` / NEVER reuses a one-time key!)
/// and refresh each authorized proxy's subtree / epoch tree cleanly across 32-view and 128-view boundaries.
fn sign_proxy_quorum_monotonic(
    g: &mut PqBridgeState,
    indices: &[usize],
    digest: &Hash32,
) -> (u64, Vec<(usize, penumbra_consensus_simplex::NotarizeVote)>, u64) {
    const PROXY_UPPER_DEPTH: usize = 2; // 4 subtrees * 32 views = 128 views per proxy EpochTree
    const PROXY_EPOCH_VIEWS: u64 = 128;

    let view = g.proxy_view;
    g.proxy_view = g.proxy_view.saturating_add(1);
    let base_view = (view / 32) * 32;

    let mut sigs = Vec::with_capacity(indices.len());
    let mut signed_power = 0u64;
    for &idx in indices {
        if let Some((seed, node)) = g.proxy_signers.get_mut(&idx) {
            // Rotate the proxy's EpochTree cleanly before exceeding its 128-view capacity
            let tree_base = node.epoch_tree().epoch_base_view;
            let tree_end = tree_base.saturating_add(PROXY_EPOCH_VIEWS);
            if view < tree_base || view >= tree_end {
                let new_seed = blake3_hash(
                    b"penumbra2-proxy-epoch-rotate",
                    format!("{idx}:{view}").as_bytes(),
                );
                *seed = new_seed;
                *node = SimplexValidatorNode::new(idx, new_seed, base_view, PROXY_UPPER_DEPTH);
            }
            let vote = node.sign_notarize_digest(view, digest);
            // Sync active NFT's EpochRegistration cleanly
            if let Some(vault) = g.proxy_registry.vaults.get_mut(&idx) {
                signed_power = signed_power.saturating_add(vault.voting_power);
                if let Some(nft) = vault.active_nft.as_mut() {
                    let pub_id = node.public_identity();
                    nft.proxy_identity.validator_id = pub_id.validator_id;
                    nft.proxy_identity.epoch_root = pub_id.epoch_root;
                    nft.proxy_identity.registration = pub_id.registration;
                }
            }
            sigs.push((idx, vote));
        }
    }
    (view, sigs, signed_power)
}

async fn handle_escrow_deposit(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EscrowDepositRequest>,
) -> std::result::Result<Json<EscrowDepositReceipt>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    if st.mainnet_mode || st.external_custody_only {
        return Err((
            StatusCode::FORBIDDEN,
            "unverified devnet escrow deposit endpoint is disabled in mainnet / external-custody mode"
                .to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if req.amount == 0 {
        return Err((StatusCode::BAD_REQUEST, "amount must be > 0".to_string()));
    }
    let clean_txid = req.l1_txid.trim().to_ascii_lowercase();
    let clean_recipient = req.recipient_pq_addr.trim().to_string();
    if clean_txid.is_empty() || clean_recipient.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "l1_txid and recipient_pq_addr must be non-empty".to_string(),
        ));
    }
    let is_btc = req.chain.eq_ignore_ascii_case("bitcoin") || req.chain.eq_ignore_ascii_case("btc");
    let chain_tag = if is_btc {
        "bitcoin-taproot".to_string()
    } else {
        "zcash-orchard".to_string()
    };
    let replay_key = (chain_tag.clone(), clean_txid.clone());
    let qmdb_key = format!("escrow/deposits/{chain_tag}/{clean_txid}").into_bytes();
    if g.seen_escrow_deposits.contains(&replay_key) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("duplicate L1 deposit replay rejected for {chain_tag}:{clean_txid}"),
        ));
    }
    let att = DepositAttestation {
        chain_tag: chain_tag.clone(),
        genesis_hash: if is_btc {
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f".to_string()
        } else {
            "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08".to_string()
        },
        branch_id: if is_btc { "mainnet".into() } else { "42e13092".into() },
        block_hash: hex::encode(blake3_hash(b"l1-block", clean_txid.as_bytes())),
        confirmations: if is_btc { 6 } else { 24 },
        txid: clean_txid.clone(),
        amount: req.amount,
        recipient_pq_addr: clean_recipient.clone(),
    };
    let digest = att.digest();
    let epoch = g.pool.nullifiers.current_epoch;
    let total_power: u64 = g
        .proxy_registry
        .vaults
        .values()
        .map(|v| v.voting_power)
        .fold(0u64, |a, b| a.saturating_add(b));
    let authorized_indices: Vec<usize> = g
        .proxy_registry
        .vaults
        .keys()
        .copied()
        .filter(|&i| {
            g.proxy_registry
                .is_authorized(i, EscrowProxyScope::DEPOSIT_WATCH, epoch)
        })
        .collect();
    let (view, sigs, signed_power) = sign_proxy_quorum_monotonic(&mut g, &authorized_indices, &digest);
    let cert = DepositQuorumCert {
        attestation: att,
        view,
        signatures: sigs,
    };
    verify_deposit_quorum_via_proxy(&cert, &g.proxy_registry, epoch)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("proxy deposit quorum failed: {e}")))?;
    // Enforce dynamic staked-UM security budget cap & advance TokenFactory MintCapability(seq)!
    g.security_budget
        .check_and_record_mint(is_btc, req.amount)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    // Persist replay marker in QMDB so restart cannot allow double-mint!
    let _ = g.evm_qmdb.put(
        qmdb_key,
        format!("{}:{}", req.amount, clean_recipient).into_bytes(),
    );
    let _ = g
        .evm_qmdb
        .commit()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    g.seen_escrow_deposits.insert(replay_key);

    let receipt = EscrowDepositReceipt {
        chain: chain_tag,
        l1_txid: clean_txid,
        amount: req.amount,
        recipient_pq_addr: clean_recipient,
        attestation_digest: hex::encode(digest),
        quorum_voting_power: signed_power,
        total_voting_power: total_power,
        verified_via_proxy_nft: true,
        timestamp_ms: now_unix_ms(),
    };
    g.deposits.insert(0, receipt.clone());
    g.deposits.truncate(20);
    Ok(Json(receipt))
}

async fn handle_escrow_withdraw(
    State(st): State<PqHttpState>,
    Json(req): Json<EscrowWithdrawRequest>,
) -> std::result::Result<Json<EscrowWithdrawReceipt>, (StatusCode, String)> {
    if st.mainnet_mode || st.external_custody_only {
        return Err((
            StatusCode::FORBIDDEN,
            "unverified devnet escrow withdrawal endpoint is disabled in mainnet / external-custody mode"
                .to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if req.amount == 0 {
        return Err((StatusCode::BAD_REQUEST, "amount must be > 0".to_string()));
    }
    let is_btc = req.chain.eq_ignore_ascii_case("bitcoin") || req.chain.eq_ignore_ascii_case("btc");
    let epoch = g.pool.nullifiers.current_epoch;
    let authorized_signers: Vec<usize> = g
        .proxy_registry
        .vaults
        .keys()
        .copied()
        .filter(|&i| {
            g.proxy_registry
                .is_authorized(i, EscrowProxyScope::FROST_SIGNER, epoch)
        })
        .collect();
    let sighash = blake3_hash(
        b"penumbra2-l1-withdrawal",
        format!("{}:{}:{}", req.chain, req.destination_l1_addr, req.amount).as_bytes(),
    );
    let sig = if is_btc {
        g.bitcoin_frost
            .sign_withdrawal_by_validators(&authorized_signers, &sighash)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("BTC.test FROST sign failed: {e}")))?
    } else {
        g.zcash_frost
            .sign_withdrawal_by_validators(&authorized_signers, &sighash)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("TAZ FROST sign failed: {e}")))?
    };

    let receipt = EscrowWithdrawReceipt {
        chain: sig.chain.tag().to_string(),
        amount: req.amount,
        destination_l1_addr: req.destination_l1_addr,
        threshold: sig.threshold,
        total_shares: sig.num_validators,
        signing_validators: authorized_signers,
        signature_hex: hex::encode(&sig.signature_bytes),
        group_key_hex: hex::encode(&sig.group_key_bytes),
        verified: sig.verified,
        timestamp_ms: now_unix_ms(),
    };
    g.security_budget.record_burn(is_btc, req.amount);
    g.withdrawals.insert(0, receipt.clone());
    g.withdrawals.truncate(20);
    Ok(Json(receipt))
}

async fn handle_escrow_room_open(
    State(st): State<PqHttpState>,
    Json(req): Json<EscrowOpenRoomRequest>,
) -> std::result::Result<Json<EscrowRoomDto>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if req.pot_amount == 0 {
        return Err((StatusCode::BAD_REQUEST, "pot_amount must be > 0".to_string()));
    }
    if g.room_records.len() >= 256 {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "escrow room capacity limit reached".to_string(),
        ));
    }
    let fee_bps = req.escrow_fee_bps.unwrap_or(100);
    if fee_bps > 2_500 {
        return Err((
            StatusCode::BAD_REQUEST,
            "escrow_fee_bps must be <= 2500 (25%)".to_string(),
        ));
    }
    let is_btc = req.chain.eq_ignore_ascii_case("bitcoin") || req.chain.eq_ignore_ascii_case("btc");
    let total_shares = req.total_shares.unwrap_or(21).clamp(7, 100);
    let stakes: Vec<(usize, u64)> = g
        .proxy_registry
        .vaults
        .values()
        .map(|v| (v.validator_index, v.voting_power.max(1)))
        .collect();
    let alloc = StakeWeightedAllocation::from_stakes(&stakes, total_shares)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let room_id = blake3_hash(
        b"penumbra2-escrow-room",
        format!("{}:{}:{}:{}", req.label, req.chain, now_unix_ms(), g.room_records.len()).as_bytes(),
    );
    let room_id_hex = hex::encode(room_id);

    g.security_budget
        .check_and_record_room_open(is_btc, req.pot_amount)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let escrow_addr = if is_btc {
        let room = match BitcoinNestedEscrowRoom::open(room_id, alloc.clone()) {
            Ok(r) => r,
            Err(e) => {
                g.security_budget.record_room_close(is_btc, req.pot_amount);
                return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
            }
        };
        let spk = room.p2tr_script_pubkey_hex();
        g.btc_rooms.insert(room_id_hex.clone(), room);
        spk
    } else {
        let room = match ZcashNestedEscrowRoom::open(room_id, alloc.clone()) {
            Ok(r) => r,
            Err(e) => {
                g.security_budget.record_room_close(is_btc, req.pot_amount);
                return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
            }
        };
        let pk = hex::encode(room.group_key_bytes());
        g.zec_rooms.insert(room_id_hex.clone(), room);
        pk
    };

    let dto = EscrowRoomDto {
        room_id: room_id_hex.clone(),
        chain: if is_btc {
            "bitcoin-taproot".to_string()
        } else {
            "zcash-orchard".to_string()
        },
        label: req.label,
        pot_amount: req.pot_amount,
        escrow_fee_bps: fee_bps,
        escrow_address_hex: escrow_addr,
        inner_threshold: alloc.threshold,
        inner_total_shares: alloc.total_shares,
        status: "open".to_string(),
        settlement_path: None,
        signature_hex: None,
    };
    g.room_records.insert(room_id_hex, dto.clone());
    Ok(Json(dto))
}

async fn handle_escrow_room_settle(
    State(st): State<PqHttpState>,
    Json(req): Json<EscrowSettleRoomRequest>,
) -> std::result::Result<Json<EscrowRoomDto>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let Some(mut dto) = g.room_records.get(&req.room_id).cloned() else {
        return Err((StatusCode::NOT_FOUND, format!("room {} not found", req.room_id)));
    };
    if dto.status != "open" {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("room {} is already settled", req.room_id),
        ));
    }
    let is_btc = dto.chain == "bitcoin-taproot";
    let is_dispute = req.mode.eq_ignore_ascii_case("dispute");
    let winner_seat = req.winner_seat.unwrap_or(SEAT_ALICE);
    if winner_seat != SEAT_ALICE && winner_seat != SEAT_BOB {
        return Err((StatusCode::BAD_REQUEST, "winner_seat must be 1 (Alice) or 2 (Bob)".into()));
    }
    let sighash = blake3_hash(
        b"penumbra2-room-payout",
        format!(
            "{}:{}:{}:{}",
            dto.room_id,
            req.mode,
            winner_seat,
            req.transcript_note.as_deref().unwrap_or("settled")
        )
        .as_bytes(),
    );

    let settlement = if !is_dispute {
        if is_btc {
            let room = g
                .btc_rooms
                .get(&req.room_id)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "btc room missing".to_string()))?;
            room.settle_cooperative(&sighash)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
        } else {
            let room = g
                .zec_rooms
                .get(&req.room_id)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "zec room missing".to_string()))?;
            room.settle_cooperative(&sighash)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
        }
    } else {
        let mut room_id_bytes = [0u8; 32];
        if let Ok(decoded) = hex::decode(&dto.room_id) {
            if decoded.len() == 32 {
                room_id_bytes.copy_from_slice(&decoded);
            }
        }
        let claim = DisputeClaim {
            room_id: room_id_bytes,
            chain: if is_btc {
                CustodyChain::BitcoinTaproot
            } else {
                CustodyChain::ZcashOrchard
            },
            winner_seat,
            pot_amount: dto.pot_amount,
            escrow_fee_bps: dto.escrow_fee_bps,
            transcript_hash: blake3_hash(
                b"zk.poker-transcript",
                req.transcript_note.as_deref().unwrap_or("dispute").as_bytes(),
            ),
            payout_sighash: sighash.to_vec(),
        };
        let fee = claim.protocol_fee();
        let digest = claim.verdict_digest();
        let epoch = g.pool.nullifiers.current_epoch;

        let judges: Vec<usize> = g
            .proxy_registry
            .vaults
            .keys()
            .copied()
            .filter(|&i| {
                g.proxy_registry
                    .is_authorized(i, EscrowProxyScope::DISPUTE_JUDGE, epoch)
            })
            .collect();
        let (view, sigs, _) = sign_proxy_quorum_monotonic(&mut g, &judges, &digest);
        let verdict = DisputeVerdictCert {
            claim,
            view,
            signatures: sigs,
        };
        let settled = if is_btc {
            let room = g
                .btc_rooms
                .get(&req.room_id)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "btc room missing".to_string()))?;
            room.settle_dispute_via_proxy(&verdict, &g.proxy_registry, epoch, &judges, &sighash)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
        } else {
            let room = g
                .zec_rooms
                .get(&req.room_id)
                .ok_or_else(|| (StatusCode::NOT_FOUND, "zec room missing".to_string()))?;
            room.settle_dispute_via_proxy(&verdict, &g.proxy_registry, epoch, &judges, &sighash)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
        };
        g.proxy_registry.credit_protocol_fee(!is_btc, fee);
        settled
    };

    dto.status = "settled".to_string();
    dto.settlement_path = Some(settlement.path);
    dto.signature_hex = Some(hex::encode(settlement.signature_bytes));
    g.security_budget.record_room_close(is_btc, dto.pot_amount);
    g.room_records.insert(req.room_id, dto.clone());
    Ok(Json(dto))
}

async fn handle_escrow_proxy_rotate(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EscrowRotateProxyRequest>,
) -> std::result::Result<Json<EscrowInfoResponse>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let epoch = g.pool.nullifiers.current_epoch;
    let next_gen = g
        .proxy_registry
        .vaults
        .get(&req.validator_index)
        .map(|v| v.current_generation + 1)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "validator vault not found".to_string()))?;
    let seed = blake3_hash(
        b"penumbra2-rotated-proxy-seed",
        format!("{}:{}", req.validator_index, next_gen).as_bytes(),
    );
    let hot_node = SimplexValidatorNode::new(req.validator_index, seed, 0, 2);
    let scope = EscrowProxyScope::new(
        req.scope_bits
            .unwrap_or(EscrowProxyScope::OPERATOR_DEFAULT.0),
    );
    let label = req
        .operator_label
        .unwrap_or_else(|| format!("escrow-proxy-v{}-gen{}", req.validator_index, next_gen));
    g.proxy_registry
        .mint_operator_nft(
            req.validator_index,
            scope,
            hot_node.public_identity(),
            epoch,
            None,
            label,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.proxy_signers.insert(req.validator_index, (seed, hot_node));
    Ok(Json(build_escrow_info(&g)))
}

async fn handle_escrow_proxy_slash(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EscrowSlashProxyRequest>,
) -> std::result::Result<Json<EscrowInfoResponse>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let epoch = g.pool.nullifiers.current_epoch;
    let gen = g
        .proxy_registry
        .vaults
        .get(&req.validator_index)
        .and_then(|v| v.active_nft.as_ref().map(|n| n.generation))
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "no active operator NFT to slash".to_string()))?;
    let fault = match req.fault_kind.as_str() {
        "unauthorized_spend" => EscrowSlashFault::UnauthorizedL1Spend {
            chain_tag: "bitcoin-taproot".into(),
            sighash_hex: "deadbeef".into(),
        },
        "false_deposit" => EscrowSlashFault::FalseDepositAttestation {
            chain_tag: "zcash-orchard".into(),
            txid: "spoofed_testnet_tx".into(),
        },
        _ => EscrowSlashFault::LivenessOffline {
            epoch,
            missed_rounds: 3,
        },
    };
    g.proxy_registry
        .apply_escrow_slash(req.validator_index, gen, epoch, fault)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let total_vp: u64 = g.proxy_registry.vaults.values().map(|v| v.voting_power).sum();
    g.security_budget.total_bonded_um = total_vp.saturating_mul(100);
    Ok(Json(build_escrow_info(&g)))
}

async fn handle_evm_info(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<EvmBridgeInfoResponse>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(EvmBridgeInfoResponse {
        chains: penumbra_consensus_simplex::supported_evm_testnets(),
        qmdb_root: hex::encode(g.evm_qmdb.root()),
        deposits: g.evm_deposits.clone(),
        withdrawals: g.evm_withdrawals.clone(),
    }))
}

async fn handle_evm_withdrawals(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<Vec<EvmWithdrawReceiptDto>>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.evm_withdrawals.clone()))
}

async fn handle_consensus_bridge_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let validators = crate::bridge_proofs::validator_entries_from_public(&g.active_validator_entries)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let val_json: Vec<serde_json::Value> = validators
        .iter()
        .enumerate()
        .map(|(i, v)| {
            serde_json::json!({
                "index": i,
                "validator_id_hex": hex::encode(v.validator_id),
                "base_view": v.base_view,
                "upper_depth": v.upper_depth,
                "epoch_root_hex": hex::encode(v.epoch_root),
                "voting_power": v.voting_power,
            })
        })
        .collect();
    let qmdb_root = g.evm_qmdb.root();
    let matching_block = g
        .archived_blocks
        .values()
        .rev()
        .find(|b| b.header.app_state_root == qmdb_root)
        .map(|b| (b.header.height, b.header.view));
    let available_rotation_epochs: Vec<u64> = g.epoch_rotation_proofs.keys().copied().collect();
    let simplex_epoch = st
        .replicated_handle
        .as_ref()
        .map(|h| h.current_epoch())
        .unwrap_or(g.view / 512);
    Ok(Json(serde_json::json!({
        "simplex_epoch": simplex_epoch,
        "current_view": g.view,
        "current_height": g.height,
        "qmdb_app_state_root": hex::encode(qmdb_root),
        "jmt_app_hash": hex::encode(g.last_app_hash),
        "latest_committed_height": matching_block.map(|x| x.0),
        "latest_committed_view": matching_block.map(|x| x.1),
        "validators": val_json,
        "available_rotation_epochs": available_rotation_epochs,
    })))
}

async fn handle_evm_withdrawal_proof(
    State(st): State<PqHttpState>,
    Path(seq): Path<u64>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let wd = g
        .evm_withdrawals
        .iter()
        .find(|w| w.sequence == seq && w.burn_verified)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("burn-verified EVM withdrawal #{seq} not found"),
            )
        })?;
    let wd_root_arr: Option<[u8; 32]> = hex::decode(wd.qmdb_root.trim())
        .ok()
        .and_then(|v| v.try_into().ok());
    let blk = wd_root_arr
        .and_then(|r| {
            g.archived_blocks
                .values()
                .rev()
                .find(|b| b.header.app_state_root == r)
        })
        .or_else(|| {
            let cur = g.evm_qmdb.root();
            g.archived_blocks
                .values()
                .rev()
                .find(|b| b.header.app_state_root == cur)
        })
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                "waiting for next finalized Simplex block to commit current QMDB root".to_string(),
            )
        })?;
    let host_proof = g
        .evm_qmdb
        .prove_inclusion(wd.qmdb_key.as_bytes())
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to build QMDB MMR inclusion proof for withdrawal".to_string(),
            )
        })?;
    let pkt_payload = format!(
        "{}:{}:{}:{}",
        wd.chain_id,
        wd.asset,
        wd.amount_micro,
        wd.recipient_evm_addr.to_lowercase()
    );
    let validators = crate::bridge_proofs::validator_entries_from_public(&g.active_validator_entries)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (packet_proof_bytes, app_root) = crate::bridge_proofs::build_and_verify_bridge_packet_proof(
        blk,
        &host_proof,
        wd.qmdb_key.as_bytes().to_vec(),
        pkt_payload.into_bytes(),
        &validators,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "sequence": wd.sequence,
        "chain_id": wd.chain_id,
        "asset": wd.asset,
        "amount_micro": wd.amount_micro,
        "recipient_evm_addr": wd.recipient_evm_addr,
        "height": blk.header.height,
        "view": blk.header.view,
        "simplex_epoch": blk.header.view / 512,
        "app_state_root": hex::encode(app_root),
        "qmdb_key": wd.qmdb_key,
        "packet_proof_hex": hex::encode(packet_proof_bytes),
        "verified_by_no_std_verifier": true,
    })))
}

async fn handle_epoch_rotation_proof(
    State(st): State<PqHttpState>,
    Path(epoch): Path<u64>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let proof_bytes = g.epoch_rotation_proofs.get(&epoch).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("no archived Simplex epoch rotation proof for epoch {epoch}"),
        )
    })?;
    Ok(Json(serde_json::json!({
        "epoch": epoch,
        "rotation_proof_hex": hex::encode(proof_bytes),
        "verified_by_no_std_verifier": true,
    })))
}

async fn handle_evm_deposit(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EvmDepositRequest>,
) -> std::result::Result<Json<EvmDepositReceiptDto>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let verify_live = req.verify_live_rpc.unwrap_or(false);
    if !verify_live {
        return Err((
            StatusCode::FORBIDDEN,
            "unverified synthetic EVM deposits are disabled; use cryptographic light-client prove-deposit"
                .to_string(),
        ));
    }
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(req.chain_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let asset_req = req.asset.trim();
    let asset = spec
        .supported_assets
        .iter()
        .find(|a| a.eq_ignore_ascii_case(asset_req))
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("asset '{asset_req}' not supported on {}", spec.name),
            )
        })?;
    if req.amount_micro == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "amount_micro must be > 0".to_string(),
        ));
    }
    let clean_recipient = req.recipient_pq_addr.trim().to_string();
    if clean_recipient.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "recipient_pq_addr must be non-empty".to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified Sepolia deposits are disabled; use POST /bridge/eth/prove-deposit with a Beacon BLS12-381 + receipt MPT proof"
                .to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified BSC Testnet deposits are disabled; use POST /bridge/bsc/prove-deposit with a BEP-126 BLS12-381 + receipt MPT proof"
                .to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_CHAIN_ID {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified Base Sepolia deposits are disabled; use POST /bridge/base/prove-deposit anchored to Sepolia L1 LC"
                .to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::l2_light_client::ARB_SEPOLIA_CHAIN_ID {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified Arbitrum Sepolia deposits are disabled; use POST /bridge/arb/prove-deposit anchored to Sepolia L1 LC"
                .to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::cometbft_light_client::INJECTIVE_EVM_CHAIN_ID {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified Injective deposits are disabled; use POST /bridge/inj/prove-deposit with a CometBFT Ed25519 + ICS-23 IAVL proof"
                .to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::polkadot_light_client::POLKADOT_PASEO_EVM_CHAIN_ID
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified Polkadot Paseo deposits are disabled; use POST /bridge/dot/prove-deposit with a GRANDPA Ed25519 + Blake2-256 trie proof"
                .to_string(),
        ));
    }
    if req.chain_id == penumbra_consensus_simplex::CHAIN_ID_TEMPO_MODERATO
        || req.chain_id == penumbra_consensus_simplex::CHAIN_ID_TEMPO_MAINNET
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "unverified Tempo deposits are disabled; use POST /bridge/tempo/prove-deposit with a Commonware BLS12-381 MinSig + receipt MPT proof"
                .to_string(),
        ));
    }
    if st.mainnet_mode || (st.external_custody_only && !verify_live) {
        return Err((
            StatusCode::FORBIDDEN,
            "unverified or testnet EVM deposits are disabled in mainnet / external-custody mode"
                .to_string(),
        ));
    }
    let tx_hash = match req.tx_hash.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => {
            let _ = penumbra_consensus_simplex::parse_evm_tx_hash(h)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            h.to_lowercase()
        }
        None => {
            if verify_live {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "tx_hash required when verify_live_rpc=true".to_string(),
                ));
            }
            let synth = blake3_hash(
                b"penumbra2-evm-testnet-tx",
                format!(
                    "{}:{}:{}:{}:{}",
                    spec.chain_id,
                    asset,
                    req.amount_micro,
                    clean_recipient,
                    now_unix_ms()
                )
                .as_bytes(),
            );
            format!("0x{}", hex::encode(synth))
        }
    };

    // Fail-closed live JSON-RPC check using ONLY the static allowlisted chain RPC (prevents SSRF/spoofing!)
    let (live_rpc_verified, confirmations, block_hash_str) = if verify_live {
        let rpc_url = &spec.default_rpc_url;
        let verified = penumbra_consensus_simplex::verify_evm_deposit_rpc(
            rpc_url,
            spec.chain_id,
            &tx_hash,
            &spec.vault_contract,
            &asset,
            req.amount_micro,
            &clean_recipient,
            spec.min_confirmations,
        )
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("EVM RPC verify failed: {e}")))?;
        (true, verified.confirmations, hex::encode(verified.receipt_commitment))
    } else {
        (
            false,
            spec.min_confirmations,
            hex::encode(blake3_hash(b"evm-testnet-block", tx_hash.as_bytes())),
        )
    };

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let replay_key = (spec.chain_id, tx_hash.clone());
    let qmdb_key = format!("ibcv2/deposits/{}/{}", spec.chain_id, tx_hash).into_bytes();
    if g.seen_evm_deposits.contains(&replay_key) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("duplicate EVM deposit replay rejected for chain {} tx {}", spec.chain_id, tx_hash),
        ));
    }

    let att = DepositAttestation {
        chain_tag: format!("evm-{}", spec.chain_id),
        genesis_hash: format!("evm-chain-{}", spec.chain_id),
        branch_id: spec.slug.clone(),
        block_hash: block_hash_str,
        confirmations: confirmations as i64,
        txid: tx_hash.clone(),
        amount: req.amount_micro,
        recipient_pq_addr: clean_recipient.clone(),
    };
    let digest = att.digest();
    let epoch = g.pool.nullifiers.current_epoch;
    let total_power: u64 = g
        .proxy_registry
        .vaults
        .values()
        .map(|v| v.voting_power)
        .fold(0u64, |a, b| a.saturating_add(b));
    let authorized_indices: Vec<usize> = g
        .proxy_registry
        .vaults
        .keys()
        .copied()
        .filter(|&i| {
            g.proxy_registry
                .is_authorized(i, EscrowProxyScope::DEPOSIT_WATCH, epoch)
        })
        .collect();
    let (view, sigs, signed_power) = sign_proxy_quorum_monotonic(&mut g, &authorized_indices, &digest);
    let cert = DepositQuorumCert {
        attestation: att,
        view,
        signatures: sigs,
    };
    verify_deposit_quorum_via_proxy(&cert, &g.proxy_registry, epoch)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("EVM proxy quorum failed: {e}")))?;

    // Commit inbound deposit receipt into QMDB & mark replay key spent!
    let qmdb_val = format!("{}:{}:{}", asset, req.amount_micro, clean_recipient).into_bytes();
    let qmdb_root = g
        .evm_qmdb
        .commit_batch(&[penumbra_consensus_simplex::QmdbOp::Put {
            key: qmdb_key,
            value: qmdb_val,
        }])
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("evm_qmdb commit_batch failed: {e}"),
            )
        })?;
    g.seen_evm_deposits.insert(replay_key);

    // Mint a real spendable PQ shielded note strictly through InteropTurnstile manhole.
    let (pq_position, pq_note_hex) = if let Some(_pq_addr) =
        penumbra_pq_pool::PqAddress::from_penumbra2_string(&clean_recipient)
    {
        let tx_hash_bytes: [u8; 32] = decode_hex_32(&tx_hash)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid tx_hash: {e}")))?;
        let mint_denom = if asset == "UM" { "upenumbra" } else { asset.as_str() };
        let vault_bytes = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
            .unwrap_or([0u8; 20]);
        let minted = mint_via_interop_turnstile(
            &mut g,
            InteropMintRequest {
                chain_id: spec.chain_id,
                proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                    vault: vault_bytes,
                    nonce: u64::from_be_bytes(tx_hash_bytes[..8].try_into().unwrap_or([0u8; 8])),
                },
                recipient: &clean_recipient,
                denom: mint_denom,
                amount_base: req.amount_micro,
                rseed_domain: b"penumbra2-evm-deposit-rseed-v1",
                rseed_input: format!("{}:{}:{}", spec.chain_id, tx_hash, mint_denom).as_bytes(),
            },
        )?;
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
        (minted.0, minted.1)
    } else {
        (None, None)
    };

    let receipt = EvmDepositReceiptDto {
        chain_id: spec.chain_id,
        chain_name: spec.name.clone(),
        asset: asset.clone(),
        amount_micro: req.amount_micro,
        tx_hash,
        recipient_pq_addr: clean_recipient,
        live_rpc_verified,
        confirmations,
        quorum_voting_power: signed_power,
        total_voting_power: total_power,
        qmdb_root: hex::encode(qmdb_root),
        timestamp_ms: now_unix_ms(),
        pq_position,
        pq_note_hex,
    };
    g.evm_deposits.insert(0, receipt.clone());
    g.evm_deposits.truncate(20);

    push_tape(
        &mut g,
        "evm",
        &asset,
        &spec.native_symbol,
        format!(
            "Deposit {:.4} {} from {} ({})",
            req.amount_micro as f64 / 1_000_000.0,
            asset,
            spec.name,
            if live_rpc_verified { "live RPC" } else { "testnet" }
        ),
        None,
    );

    Ok(Json(receipt))
}

async fn handle_evm_withdraw(
    State(st): State<PqHttpState>,
    Json(req): Json<EvmWithdrawRequest>,
) -> std::result::Result<Json<EvmWithdrawReceiptDto>, (StatusCode, String)> {
    if st.mainnet_mode || st.external_custody_only {
        return Err((
            StatusCode::FORBIDDEN,
            "unverified devnet EVM withdrawal endpoint is disabled in mainnet / external-custody mode"
                .to_string(),
        ));
    }
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(req.chain_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let asset_req = req.asset.trim();
    let asset = spec
        .supported_assets
        .iter()
        .find(|a| a.eq_ignore_ascii_case(asset_req))
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("asset '{asset_req}' not supported on {}", spec.name),
            )
        })?;
    if req.amount_micro == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "amount_micro must be > 0".to_string(),
        ));
    }
    let addr_bytes = penumbra_consensus_simplex::parse_evm_address(&req.recipient_evm_addr)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let clean_addr = format!("0x{}", hex::encode(addr_bytes));

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;

    // Fail-closed burn binding: require a matching, UNCONSUMED Ligerito-verified shielded burn
    // committed into the PQ pool and canonically authorized by `validate_ibcv2_evm_burn_flow`
    // before issuing any QMDB outbound packet/proof.
    let requested_burn_hex = req
        .pq_burn_tx_hash
        .as_deref()
        .map(|s| s.trim().trim_start_matches("0x").to_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));

    let mut matched_burn: Option<(String, u64, String)> = None;
    for pkt in g.pool.pending_ibcv2_packets.iter().rev() {
        if pkt.evm_chain_id != spec.chain_id
            || pkt.amount != req.amount_micro
            || pkt.recipient_evm_addr != addr_bytes
        {
            continue;
        }
        let Ok((canon_asset, export_denom)) = validate_ibcv2_evm_burn_flow(
            pkt.evm_chain_id,
            pkt.token_contract,
            pkt.asset_id,
        ) else {
            continue;
        };
        if canon_asset != asset {
            continue;
        }
        let h_hex = hex::encode(pkt.tx_effect_hash);
        if let Some(ref want) = requested_burn_hex {
            if &h_hex != want {
                continue;
            }
        }
        let consumed_key = format!("ibcv2/consumed_burns/{h_hex}/{}", pkt.sequence);
        if g.evm_qmdb.get(consumed_key.as_bytes()).is_some() {
            continue;
        }
        matched_burn = Some((h_hex, pkt.sequence, export_denom.to_string()));
        break;
    }
    let (burn_hash_hex, burn_pkt_seq, canon_export_denom) = matched_burn.ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "no matching unconsumed shielded burn found in PQ pool; submit a verified withdraw tx first"
                .to_string(),
        )
    })?;

    let seq = g.evm_next_seq.max(1);
    let next_seq = seq.saturating_add(1);

    let qmdb_key_str = format!("ibcv2/packets/{}/{}", spec.chain_id, seq);
    let pkt_payload = format!("{}:{}:{}:{}", spec.chain_id, asset, req.amount_micro, clean_addr);
    let consumed_key = format!("ibcv2/consumed_burns/{burn_hash_hex}/{burn_pkt_seq}");
    let qmdb_root = g
        .evm_qmdb
        .commit_batch(&[
            penumbra_consensus_simplex::QmdbOp::Put {
                key: qmdb_key_str.as_bytes().to_vec(),
                value: pkt_payload.as_bytes().to_vec(),
            },
            penumbra_consensus_simplex::QmdbOp::Put {
                key: consumed_key.as_bytes().to_vec(),
                value: format!("{}:{}", spec.chain_id, seq).into_bytes(),
            },
            penumbra_consensus_simplex::QmdbOp::Put {
                key: b"ibcv2/meta/next_seq".to_vec(),
                value: next_seq.to_be_bytes().to_vec(),
            },
        ])
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("evm_qmdb commit_batch failed: {e}"),
            )
        })?;
    g.evm_next_seq = next_seq;
    let proof = g
        .evm_qmdb
        .prove_inclusion(qmdb_key_str.as_bytes())
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to build QMDB MMR inclusion proof".to_string(),
            )
        })?;
    let mmr_verified = penumbra_consensus_simplex::verify_qmdb_inclusion(
        &qmdb_root,
        qmdb_key_str.as_bytes(),
        pkt_payload.as_bytes(),
        &proof,
    );
    if !mmr_verified {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "QMDB MMR inclusion self-check failed".to_string(),
        ));
    }
    let proof_bytes = postcard::to_allocvec(&proof)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?;

    let wrapped_um_contract = if asset == "UM" {
        spec.wrapped_um_contract.clone()
    } else {
        None
    };
    let receipt = EvmWithdrawReceiptDto {
        sequence: seq,
        chain_id: spec.chain_id,
        chain_name: spec.name.clone(),
        asset: asset.clone(),
        amount_micro: req.amount_micro,
        recipient_evm_addr: clean_addr,
        wrapped_um_contract,
        pq_burn_tx_hash: Some(burn_hash_hex),
        burn_verified: true,
        penumbra_height: g.height,
        qmdb_key: qmdb_key_str,
        qmdb_root: hex::encode(qmdb_root),
        mmr_proof_hex: hex::encode(proof_bytes),
        mmr_verified,
        timestamp_ms: now_unix_ms(),
    };
    g.evm_withdrawals.push(receipt.clone());
    if g.evm_withdrawals.len() > 4096 {
        let drain = g.evm_withdrawals.len() - 4096;
        g.evm_withdrawals.drain(0..drain);
    }
    let export_denom = canon_export_denom.as_str();
    g.interop_turnstile
        .record_outbound_export(spec.chain_id, export_denom, req.amount_micro);
    if let Err(e) = g.interop_turnstile.save(&g.interop_turnstile_path) {
        tracing::error!(error = %e, "failed to persist interop_turnstile");
    }
    if let Ok(json_bytes) = serde_json::to_vec_pretty(&g.evm_withdrawals) {
        if let Err(e) = atomic_write_fsync(&g.evm_withdrawals_path, &json_bytes) {
            tracing::error!(error = %e, "failed to persist evm_withdrawals");
        }
    }

    push_tape(
        &mut g,
        "evm",
        &asset,
        &spec.native_symbol,
        format!(
            "Withdraw {:.4} {} -> {} (QMDB MMR #{})",
            req.amount_micro as f64 / 1_000_000.0,
            asset,
            spec.name,
            seq
        ),
        None,
    );

    Ok(Json(receipt))
}

async fn handle_testnet_faucet(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FaucetRequest>,
) -> std::result::Result<Json<FaucetResponse>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    if !st.faucet_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "faucet rate limit exceeded; try again shortly".to_string(),
        ));
    }
    let addr_str = req.address.trim().to_string();
    let address: SdkAddress = addr_str.parse().map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid Penumbra address (expected penumbra1…): {e}"),
        )
    })?;

    // Default generous testnet kit: 10,000 UM + 25,000 USDC + 100 TAZ + 2 BTC.test
    let um_amt = req.um.unwrap_or(10_000_000_000).min(1_000_000_000_000);
    let usdc_amt = req.usdc.unwrap_or(25_000_000_000).min(1_000_000_000_000);
    let taz_amt = req.opzec.unwrap_or(10_000_000_000).min(1_000_000_000_000);
    let btc_amt = req.pbtc.unwrap_or(200_000_000).min(100_000_000_000);

    let specs = [
        ("UM", "upenumbra", um_amt, 1_000_000.0),
        ("USDC", NOBLE_USDC_DENOM, usdc_amt, 1_000_000.0),
        ("TAZ", "TAZ", taz_amt, 100_000_000.0),
        ("BTC.test", "BTC.test", btc_amt, 100_000_000.0),
    ];

    let mut notes = Vec::new();
    for (sym, denom_str, amt, scale) in specs {
        if amt == 0 {
            continue;
        }
        let meta = REGISTRY.parse_denom(denom_str).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("unknown denom {denom_str}"),
            )
        })?;
        notes.push((
            sym.to_string(),
            meta,
            amt,
            format!("{:.4} {}", amt as f64 / scale, sym),
        ));
    }
    if notes.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "request at least one non-zero asset".to_string()));
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    st.faucet_submit
        .send(PendingFaucetMint {
            address,
            address_str: addr_str,
            notes,
            reply: reply_tx,
        })
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "simplex driver stopped".to_string()))?;

    let resp = tokio::time::timeout(Duration::from_secs(20), reply_rx)
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "timed out waiting for faucet block".to_string()))?
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "driver dropped faucet reply".to_string()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(resp))
}

async fn handle_devnet_pq_faucet(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DevnetPqFaucetRequest>,
) -> std::result::Result<Json<DevnetPqFaucetResponse>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let clean_recipient = req.recipient_pq_addr.trim().to_string();
    let recipient_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(&clean_recipient)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid penumbra2_ recipient address".to_string()))?;
    let denom = req.denom.trim().to_string();
    if req.amount == 0 {
        return Err((StatusCode::BAD_REQUEST, "amount must be > 0".to_string()));
    }
    let asset_id = asset_id_from_denom(&denom);
    if map_pq_asset_to_sdk_id(&asset_id).is_none() {
        return Err((StatusCode::BAD_REQUEST, format!("unsupported asset denom: {denom}")));
    }
    let mut rseed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut rseed);
    let note = penumbra_pq_pool::PqNote::new(asset_id, req.amount, recipient_addr, rseed);
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let position = g
        .pool
        .insert_bridge_note_commitment(note.commitment())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("pq pool insert failed: {e}")))?;
    let note_hex = postcard::to_allocvec(&note)
        .map(hex::encode)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encode note failed: {e:?}")))?;
    drop(g);
    Ok(Json(DevnetPqFaucetResponse {
        ok: true,
        denom,
        amount: req.amount,
        position,
        note_hex,
    }))
}

async fn handle_dex_mm_close_and_refund(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DexMmCloseRequest>,
) -> std::result::Result<Json<DexMmCloseResponse>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let clean_recipient = req.recipient_pq_addr.trim().to_string();
    let recipient_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(&clean_recipient)
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid penumbra2_ recipient address".to_string()))?;
    if req.nonces_hex.is_empty() {
        return Ok(Json(DexMmCloseResponse {
            ok: true,
            closed: 0,
            refunded: Vec::new(),
        }));
    }
    let mut nonces = Vec::with_capacity(req.nonces_hex.len());
    for h in &req.nonces_hex {
        let bytes = hex::decode(h.trim())
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid nonce hex: {e}")))?;
        let arr: Hash32 = bytes
            .try_into()
            .map_err(|_| (StatusCode::BAD_REQUEST, "nonce must be 32 bytes".to_string()))?;
        nonces.push(arr);
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    st.dex_mm_close_submit
        .send(PendingDexMmClose {
            recipient_addr,
            nonces,
            reply: reply_tx,
        })
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "simplex driver stopped".to_string()))?;
    let resp = tokio::time::timeout(Duration::from_secs(20), reply_rx)
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "timed out waiting for close block".to_string()))?
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "driver dropped close reply".to_string()))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(resp))
}

async fn handle_pow_faucet_info(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let log_size = penumbra_pq_pool::faucet_pow::DEFAULT_POW_LOG_SIZE;
    let grind_bits = penumbra_pq_pool::faucet_pow::DEFAULT_POW_GRIND_BITS;
    let num_queries = penumbra_pq_pool::faucet_pow::default_pow_num_queries(grind_bits);
    let assets = serde_json::json!([
        { "symbol": "UM", "denom": "upenumbra", "decimals": 6, "reward_per_proof": "5", "reward_per_proof_base": 5_000_000u64, "max_proofs": 20u64 }
    ]);
    Ok(Json(serde_json::json!({
        "ok": true,
        "chain_id": g.chain_id,
        "log_size": log_size,
        "num_queries": num_queries,
        "grind_bits": grind_bits,
        "check_points": penumbra_pq_pool::faucet_pow::POW_CHECK_POINTS,
        "max_proof_bytes": penumbra_pq_pool::faucet_pow::MAX_POW_PROOF_BYTES,
        "ttl_secs": POW_FAUCET_TTL_MS / 1000,
        "total_proofs_verified": g.pow_faucet_verified_total,
        "total_dripped_um": g.pow_faucet_dripped_um_micro as f64 / 1_000_000.0,
        "assets": assets,
    })))
}

async fn handle_pow_faucet_challenge(
    State(st): State<PqHttpState>,
    Json(req): Json<PowFaucetChallengeRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.faucet_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for faucet challenge".to_string(),
        ));
    }
    let addr = req.address.trim().to_string();
    let is_pq_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(&addr).is_some();
    let is_v1_addr = !is_pq_addr && addr.parse::<SdkAddress>().is_ok();
    if !is_pq_addr && !is_v1_addr {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid address (expected penumbra2_... or penumbra1...)".to_string(),
        ));
    }
    let asset_req = req.asset.as_deref().unwrap_or("UM");
    let (asset, denom, decimals, reward_per_proof_base, max_proofs) =
        pow_faucet_asset_spec(asset_req).ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!(
                    "unsupported faucet asset '{asset_req}': faucet only drips native testnet UM (bridge real testnet coins via Deposit for ETH.sep, BNB.test, INJ.test, PAS, or TAZ)"
                ),
            )
        })?;
    let log_size = penumbra_pq_pool::faucet_pow::DEFAULT_POW_LOG_SIZE;
    let grind_bits = penumbra_pq_pool::faucet_pow::DEFAULT_POW_GRIND_BITS;
    let num_queries = penumbra_pq_pool::faucet_pow::default_pow_num_queries(grind_bits);

    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut seed);
    let mut id_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut OsRng, &mut id_bytes);
    let challenge_id = hex::encode(id_bytes);
    let now = now_unix_ms();

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    g.pow_faucet_challenges
        .retain(|_, c| now.saturating_sub(c.created_at_ms) < POW_FAUCET_TTL_MS && !c.claimed);
    if g.pow_faucet_challenges.len() >= POW_FAUCET_MAX_CHALLENGES {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "faucet challenge queue full; try again shortly".to_string(),
        ));
    }
    g.pow_faucet_challenges.insert(
        challenge_id.clone(),
        PowFaucetChallenge {
            seed,
            recipient: addr.clone(),
            is_pq_addr,
            asset,
            denom,
            decimals,
            reward_per_proof_base,
            max_proofs,
            log_size,
            num_queries,
            grind_bits,
            accepted_rounds: std::collections::BTreeSet::new(),
            created_at_ms: now,
            claimed: false,
        },
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "challenge_id": challenge_id,
        "seed_hex": hex::encode(seed),
        "address": addr,
        "pool": if is_pq_addr { "penumbra-2" } else { "penumbra-1" },
        "asset": asset,
        "denom": denom,
        "decimals": decimals,
        "reward_per_proof_base": reward_per_proof_base,
        "reward_per_proof_display": format_pow_amount(reward_per_proof_base, decimals, asset),
        "max_proofs": max_proofs,
        "log_size": log_size,
        "num_queries": num_queries,
        "grind_bits": grind_bits,
        "expires_at_ms": now + POW_FAUCET_TTL_MS,
    })))
}

async fn handle_pow_faucet_submit(
    State(st): State<PqHttpState>,
    Json(req): Json<PowFaucetSubmitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.faucet_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for faucet submit".to_string(),
        ));
    }
    let cid = req.challenge_id.trim().to_string();
    let proof_hex = req.proof_hex.trim();
    let max_hex_len = penumbra_pq_pool::faucet_pow::MAX_POW_PROOF_BYTES * 2;
    if proof_hex.is_empty() || proof_hex.len() > max_hex_len {
        return Err((StatusCode::BAD_REQUEST, "invalid proof_hex length".to_string()));
    }
    let proof_bytes = hex::decode(proof_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid proof_hex: {e}")))?;
    let now = now_unix_ms();

    let (seed, recipient, log_size, num_queries, grind_bits, max_proofs) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let ch = g
            .pow_faucet_challenges
            .get(&cid)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "unknown or expired challenge_id".to_string()))?;
        if ch.claimed {
            return Err((StatusCode::BAD_REQUEST, "challenge already claimed".to_string()));
        }
        if now.saturating_sub(ch.created_at_ms) >= POW_FAUCET_TTL_MS {
            return Err((StatusCode::BAD_REQUEST, "challenge expired".to_string()));
        }
        if req.round_index >= ch.max_proofs {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("round_index {} >= max_proofs {}", req.round_index, ch.max_proofs),
            ));
        }
        if ch.accepted_rounds.contains(&req.round_index) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("round_index {} already verified", req.round_index),
            ));
        }
        (ch.seed, ch.recipient.clone(), ch.log_size, ch.num_queries, ch.grind_bits, ch.max_proofs)
    };

    let round_index = req.round_index;
    let t0 = Instant::now();
    let verify_res = tokio::task::spawn_blocking(move || {
        penumbra_pq_pool::faucet_pow::verify_faucet_pow(
            &seed,
            &recipient,
            round_index,
            log_size,
            num_queries,
            grind_bits,
            &proof_bytes,
        )
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("verify join error: {e}")))?
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let verify_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if !verify_res {
        return Err((
            StatusCode::BAD_REQUEST,
            "Ligerito PoW proof verification failed".to_string(),
        ));
    }

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ch = g
        .pow_faucet_challenges
        .get_mut(&cid)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "challenge evicted".to_string()))?;
    if ch.claimed {
        return Err((StatusCode::BAD_REQUEST, "challenge already claimed".to_string()));
    }
    if !ch.accepted_rounds.insert(round_index) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("round_index {round_index} already verified"),
        ));
    }
    let accepted_proofs = ch.accepted_rounds.len() as u64;
    let credited_base = accepted_proofs.saturating_mul(ch.reward_per_proof_base);
    let asset = ch.asset;
    let decimals = ch.decimals;
    g.pow_faucet_verified_total = g.pow_faucet_verified_total.saturating_add(1);

    Ok(Json(serde_json::json!({
        "ok": true,
        "challenge_id": cid,
        "round_index": round_index,
        "verify_ms": verify_ms,
        "accepted_proofs": accepted_proofs,
        "max_proofs": max_proofs,
        "credited_base": credited_base,
        "credited_display": format_pow_amount(credited_base, decimals, asset),
        "asset": asset,
        "claimable": accepted_proofs > 0,
    })))
}

async fn handle_pow_faucet_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<PowFaucetClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.faucet_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for faucet claim".to_string(),
        ));
    }
    let cid = req.challenge_id.trim().to_string();
    let now = now_unix_ms();

    let (recipient, is_pq_addr, asset, denom, decimals, proofs_verified, amount_base) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let ch = g
            .pow_faucet_challenges
            .get_mut(&cid)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "unknown or expired challenge_id".to_string()))?;
        if ch.claimed {
            return Err((StatusCode::BAD_REQUEST, "challenge already claimed".to_string()));
        }
        if now.saturating_sub(ch.created_at_ms) >= POW_FAUCET_TTL_MS {
            return Err((StatusCode::BAD_REQUEST, "challenge expired".to_string()));
        }
        let proofs = ch.accepted_rounds.len() as u64;
        if proofs == 0 {
            return Err((
                StatusCode::BAD_REQUEST,
                "verify at least 1 Ligerito proof before claiming".to_string(),
            ));
        }
        ch.claimed = true;
        let amount = proofs.saturating_mul(ch.reward_per_proof_base);
        (
            ch.recipient.clone(),
            ch.is_pq_addr,
            ch.asset,
            ch.denom,
            ch.decimals,
            proofs,
            amount,
        )
    };
    let amount_display = format_pow_amount(amount_base, decimals, asset);

    if is_pq_addr {
        let pq_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(&recipient)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid penumbra2_ address".to_string()))?;
        let mut rseed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut OsRng, &mut rseed);
        let note = penumbra_pq_pool::PqNote::new(asset_id_from_denom(denom), amount_base, pq_addr, rseed);
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let position = g
            .pool
            .insert_bridge_note_commitment(note.commitment())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("pq pool insert failed: {e}")))?;
        let note_hex = postcard::to_allocvec(&note)
            .map(hex::encode)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encode note failed: {e:?}")))?;
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
        if asset == "UM" {
            g.pow_faucet_dripped_um_micro = g.pow_faucet_dripped_um_micro.saturating_add(amount_base as u128);
        }
        let short_addr: String = recipient.chars().take(20).collect();
        push_tape(
            &mut g,
            "faucet",
            asset,
            "penumbra-2",
            format!("Ligerito PoW ({proofs_verified} proofs): {amount_display} -> {short_addr}..."),
            None,
        );
        Ok(Json(serde_json::json!({
            "ok": true,
            "pool": "penumbra-2",
            "address": recipient,
            "asset": asset,
            "denom": denom,
            "amount_base": amount_base,
            "amount_display": amount_display,
            "proofs_verified": proofs_verified,
            "pq_position": position,
            "pq_note_hex": note_hex,
        })))
    } else {
        let address: SdkAddress = recipient
            .parse()
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid penumbra1 address: {e}")))?;
        let sdk_denom = if denom == "USDC" { NOBLE_USDC_DENOM } else { denom };
        let meta = REGISTRY
            .parse_denom(sdk_denom)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, format!("unknown denom {sdk_denom}")))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        st.faucet_submit
            .send(PendingFaucetMint {
                address,
                address_str: recipient.clone(),
                notes: vec![(asset.to_string(), meta, amount_base, amount_display.clone())],
                reply: reply_tx,
            })
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "simplex driver stopped".to_string()))?;
        let resp = tokio::time::timeout(Duration::from_secs(20), reply_rx)
            .await
            .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "timed out waiting for faucet block".to_string()))?
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "driver dropped faucet reply".to_string()))?
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
        if asset == "UM" {
            if let Ok(mut g) = st.bridge.lock() {
                g.pow_faucet_dripped_um_micro = g.pow_faucet_dripped_um_micro.saturating_add(amount_base as u128);
            }
        }
        Ok(Json(serde_json::json!({
            "ok": true,
            "pool": "penumbra-1",
            "address": recipient,
            "asset": asset,
            "denom": sdk_denom,
            "amount_base": amount_base,
            "amount_display": amount_display,
            "proofs_verified": proofs_verified,
            "height": resp.height,
        })))
    }
}

const TURNSTILE_ASSETS: &[(&str, &str, u64)] = &[
    ("UM", "upenumbra", 100_000_000_000),
    ("USDC", "USDC", 100_000_000_000_000),
    ("TAZ", "TAZ", 21_000_000_000_000),
    ("BTC.test", "BTC.test", 21_000_000_000_000),
    ("ETH.sep", "ETH.sep", 10_000_000_000_000),
    ("ETH.base-sep", "ETH.base-sep", 10_000_000_000_000),
    ("ETH.arb-sep", "ETH.arb-sep", 10_000_000_000_000),
    ("INJ.test", "INJ.test", 10_000_000_000_000),
    ("PAS", "PAS", 100_000_000_000_000),
    ("BNB.test", "BNB.test", 10_000_000_000_000),
    ("OSMO", "OSMO", 100_000_000_000_000),
    ("GM", "GM", 1_000_000_000_000),
];

fn normalize_migrate_denom(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("um") || trimmed.eq_ignore_ascii_case("upenumbra") {
        "upenumbra".to_string()
    } else if trimmed.eq_ignore_ascii_case("usdc") || trimmed.contains("uusdc") {
        "USDC".to_string()
    } else if trimmed.eq_ignore_ascii_case("taz")
        || trimmed.eq_ignore_ascii_case("zec")
        || trimmed.eq_ignore_ascii_case("pzec")
        || trimmed.eq_ignore_ascii_case("opzec")
    {
        "TAZ".to_string()
    } else if trimmed.eq_ignore_ascii_case("btc.test")
        || trimmed.eq_ignore_ascii_case("tbtc")
        || trimmed.eq_ignore_ascii_case("btc")
        || trimmed.eq_ignore_ascii_case("pbtc")
    {
        "BTC.test".to_string()
    } else if trimmed.eq_ignore_ascii_case("eth.sep")
        || trimmed.eq_ignore_ascii_case("sepeth")
        || trimmed.eq_ignore_ascii_case("eth")
    {
        "ETH.sep".to_string()
    } else if trimmed.eq_ignore_ascii_case("eth.base-sep") {
        "ETH.base-sep".to_string()
    } else if trimmed.eq_ignore_ascii_case("eth.arb-sep") {
        "ETH.arb-sep".to_string()
    } else if trimmed.eq_ignore_ascii_case("bnb.test")
        || trimmed.eq_ignore_ascii_case("tbnb")
        || trimmed.eq_ignore_ascii_case("bnb")
    {
        "BNB.test".to_string()
    } else if trimmed.eq_ignore_ascii_case("inj.test")
        || trimmed.eq_ignore_ascii_case("tinj")
        || trimmed.eq_ignore_ascii_case("inj")
    {
        "INJ.test".to_string()
    } else if trimmed.eq_ignore_ascii_case("pas") {
        "PAS".to_string()
    } else {
        trimmed.to_uppercase()
    }
}

async fn handle_migrate_info(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<PoolMigrateInfoResponse>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let assets = TURNSTILE_ASSETS
        .iter()
        .map(|&(sym, denom, default_cap)| {
            let aid = asset_id_from_denom(denom);
            let cap = g.pool.turnstile_caps.get(&aid).copied().unwrap_or(default_cap);
            let migrated = g.pool.turnstile_migrated.get(&aid).copied().unwrap_or(0);
            TurnstileAssetDto {
                symbol: sym.to_string(),
                denom: denom.to_string(),
                cap,
                migrated,
                remaining: cap.saturating_sub(migrated),
            }
        })
        .collect();
    Ok(Json(PoolMigrateInfoResponse {
        epoch: g.pool.nullifiers.current_epoch,
        anchor_root: hex::encode(g.pool.state_tree.root()),
        assets,
        recent: g.migration_receipts.clone(),
        minted: g.migration_mints.clone(),
    }))
}

fn migrate_hash(domain: &[u8], parts: &[&[u8]]) -> Hash32 {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
        buf.extend_from_slice(p);
    }
    blake3_hash(domain, &buf)
}

async fn handle_migrate_pool(
    State(st): State<PqHttpState>,
    Json(req): Json<PoolMigrateRequest>,
) -> std::result::Result<Json<PoolMigrateReceiptDto>, (StatusCode, String)> {
    // This devnet helper minted v2 notes behind an optional, unlinked v1 burn and to keys
    // derived from the public recipient string. Migration now goes through penumbra-1:
    // an Ics20Withdrawal on the penumbra-2 migration channel, minted by consensus.
    let _ = (&st, &req);
    return Err((
        StatusCode::GONE,
        "use a penumbra-1 Ics20Withdrawal on channel-18446744073709551615 to your penumbra2_ address".to_string(),
    ));
    #[allow(unreachable_code)]
    if req.items.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "select at least one asset to migrate".to_string()));
    }
    if req.items.len() > 16 {
        return Err((StatusCode::BAD_REQUEST, "at most 16 assets per migration request".to_string()));
    }
    let recipient = req.recipient_pq_addr.trim().to_string();
    if recipient.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "recipient_pq_addr is required".to_string()));
    }
    let mode = match req.mode.as_deref().unwrap_or("instant") {
        "private_drip" => "private_drip".to_string(),
        _ => "instant".to_string(),
    };
    let use_qrom = req.qrom.unwrap_or(false);

    // If the client provided a signed penumbra-1 burn transaction, execute & verify it against
    // `penumbra_sdk_app::App::deliver_tx_bytes` FIRST (fail-closed atomic v1-burn -> v2-mint!).
    if let Some(ref v1_hex) = req.v1_burn_tx_hex {
        let clean = v1_hex.trim().trim_start_matches("0x");
        if !clean.is_empty() {
            let v1_bytes = hex::decode(clean).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("invalid v1_burn_tx_hex: {e}"),
                )
            })?;
            let (v1_tx_reply, v1_tx_rx_once) = oneshot::channel();
            st.v1_submit
                .send((v1_bytes, Some(v1_tx_reply)))
                .map_err(|_| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "simplex driver stopped".to_string(),
                    )
                })?;
            let v1_res = tokio::time::timeout(Duration::from_secs(20), v1_tx_rx_once)
                .await
                .map_err(|_| {
                    (
                        StatusCode::GATEWAY_TIMEOUT,
                        "timed out waiting for penumbra-1 burn tx".to_string(),
                    )
                })?
                .map_err(|_| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "driver dropped penumbra-1 burn reply".to_string(),
                    )
                })?;
            if let Err(err_msg) = v1_res {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("penumbra-1 burn tx rejected (aborted v2 mint): {err_msg}"),
                ));
            }
        }
    }

    let (epoch, state_tree, base_seq) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let seq = g.migration_seq;
        g.migration_seq = g.migration_seq.saturating_add(1);
        (g.pool.nullifiers.current_epoch, g.pool.state_tree.clone(), seq)
    };

    let seed = blake3_hash(b"penumbra2-migrate-recipient-v1", recipient.as_bytes());
    let spend_key = PqSpendKey::from_seed(seed);

    let mut tx_batches: Vec<Vec<(String, u64, Hash32)>> = Vec::new();
    if mode == "private_drip" {
        let mut chunk_idx = 0usize;
        for (idx, item) in req.items.iter().enumerate() {
            if item.amount == 0 {
                return Err((StatusCode::BAD_REQUEST, format!("amount for {} must be > 0", item.asset)));
            }
            let denom = normalize_migrate_denom(&item.asset);
            let parts: Vec<u64> = if item.amount >= 300 {
                let third = (item.amount / 3 / 10) * 10;
                if third > 0 && third * 2 < item.amount {
                    vec![third, third, item.amount - third * 2]
                } else {
                    vec![item.amount]
                }
            } else {
                vec![item.amount]
            };
            for (p_i, part_amt) in parts.into_iter().enumerate() {
                let nf = if let Some(ref nf_hex) = item.penumbra1_nullifier {
                    let clean = nf_hex.trim().trim_start_matches("0x");
                    let raw = hex::decode(clean).map_err(|_| {
                        (StatusCode::BAD_REQUEST, format!("invalid penumbra1_nullifier hex: {nf_hex}"))
                    })?;
                    if raw.len() != 32 {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "penumbra1_nullifier must be 32 bytes (64 hex chars)".to_string(),
                        ));
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&raw);
                    if p_i == 0 {
                        arr
                    } else {
                        migrate_hash(b"penumbra1-drip-nf-v1", &[&arr, &(p_i as u64).to_le_bytes()])
                    }
                } else {
                    migrate_hash(
                        b"penumbra1-migrate-nf-v1",
                        &[
                            &base_seq.to_le_bytes(),
                            &(idx as u64).to_le_bytes(),
                            &(chunk_idx as u64).to_le_bytes(),
                            denom.as_bytes(),
                            &part_amt.to_le_bytes(),
                        ],
                    )
                };
                chunk_idx += 1;
                tx_batches.push(vec![(denom.clone(), part_amt, nf)]);
            }
        }
    } else {
        let mut single = Vec::with_capacity(req.items.len());
        for (idx, item) in req.items.iter().enumerate() {
            if item.amount == 0 {
                return Err((StatusCode::BAD_REQUEST, format!("amount for {} must be > 0", item.asset)));
            }
            let denom = normalize_migrate_denom(&item.asset);
            let nf = if let Some(ref nf_hex) = item.penumbra1_nullifier {
                let clean = nf_hex.trim().trim_start_matches("0x");
                let raw = hex::decode(clean).map_err(|_| {
                    (StatusCode::BAD_REQUEST, format!("invalid penumbra1_nullifier hex: {nf_hex}"))
                })?;
                if raw.len() != 32 {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "penumbra1_nullifier must be 32 bytes (64 hex chars)".to_string(),
                    ));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                arr
            } else {
                migrate_hash(
                    b"penumbra1-migrate-nf-v1",
                    &[
                        &base_seq.to_le_bytes(),
                        &(idx as u64).to_le_bytes(),
                        denom.as_bytes(),
                        &item.amount.to_le_bytes(),
                    ],
                )
            };
            single.push((denom, item.amount, nf));
        }
        tx_batches.push(single);
    }

    let prover = PqTxProver::with_profile(if use_qrom {
        SecurityProfile::Qrom128
    } else {
        SecurityProfile::Classical100
    });

    let mut total_prove_ms = 0.0f64;
    let mut total_proof_bytes = 0usize;
    let mut total_r1cs_constraints = 0usize;
    let mut last_resp: Option<PqSubmitTxResponse> = None;
    let mut item_receipts = Vec::new();

    for (batch_idx, batch) in tx_batches.iter().enumerate() {
        let mut outputs = Vec::with_capacity(batch.len());
        let mut external_flows = Vec::with_capacity(batch.len());
        for (i, (denom, amt, nf)) in batch.iter().enumerate() {
            let aid = asset_id_from_denom(denom);
            let rseed = migrate_hash(
                b"penumbra2-migrate-rseed",
                &[
                    &base_seq.to_le_bytes(),
                    &(batch_idx as u64).to_le_bytes(),
                    &(i as u64).to_le_bytes(),
                    nf,
                ],
            );
            outputs.push(PqNote::new(aid, *amt, spend_key.address(i as u32), rseed));
            external_flows.push(ExternalValueFlow::PoolMigrateIn {
                asset_id: aid,
                amount: *amt,
                penumbra1_nullifier: *nf,
            });
        }
        let plan = PqTransactionPlan {
            epoch,
            spends: vec![],
            outputs,
            swaps: vec![],
            external_flows,
        };
        let (tx, metrics) = prover
            .prove_tx(&plan, &state_tree, &spend_key)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("R1CS/Ligerito prove failed: {e}")))?;
        total_prove_ms += metrics.prove_ms;
        total_proof_bytes += metrics.proof_bytes;
        total_r1cs_constraints += metrics.r1cs_constraints as usize;

        let tx_bytes = postcard::to_allocvec(&tx)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("serialize tx: {e:?}")))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        st.pq_submit
            .send(PendingPqTx {
                tx_bytes,
                encrypted_memos: Vec::new(),
                swap_recipient: None,
                reply: reply_tx,
            })
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "simplex driver stopped".to_string()))?;
        let resp = tokio::time::timeout(Duration::from_secs(20), reply_rx)
            .await
            .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "timed out waiting for finality".to_string()))?
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "driver dropped reply".to_string()))?;
        if !resp.ok {
            return Err((
                StatusCode::BAD_REQUEST,
                resp.error.unwrap_or_else(|| "migration tx rejected by pool".to_string()),
            ));
        }
        for (i, (denom, amt, nf)) in batch.iter().enumerate() {
            item_receipts.push(PoolMigrateItemReceipt {
                asset: denom.clone(),
                amount: *amt,
                penumbra1_nullifier: hex::encode(nf),
                output_position: resp.first_output_pos.saturating_add(i as u64),
            });
        }
        last_resp = Some(resp);
    }

    let final_resp = last_resp.ok_or_else(|| {
        (StatusCode::INTERNAL_SERVER_ERROR, "no migration batch executed".to_string())
    })?;

    let receipt = PoolMigrateReceiptDto {
        sequence: base_seq,
        mode: mode.clone(),
        profile: if use_qrom { "Qrom128" } else { "Fast128" }.to_string(),
        recipient_pq_addr: recipient,
        height: final_resp.height,
        view: final_resp.view,
        epoch: final_resp.epoch,
        tx_count: tx_batches.len(),
        r1cs_constraints: total_r1cs_constraints,
        proof_bytes: total_proof_bytes,
        prove_ms: total_prove_ms,
        block_ms: final_resp.block_ms,
        zoda_root: final_resp.zoda_root,
        items: item_receipts.clone(),
        timestamp_ms: now_unix_ms(),
    };

    if let Ok(mut g) = st.bridge.lock() {
        g.migration_receipts.insert(0, receipt.clone());
        g.migration_receipts.truncate(20);
        let summary_assets: Vec<String> = req
            .items
            .iter()
            .map(|it| format!("{} {}", it.amount, normalize_migrate_denom(&it.asset)))
            .collect();
        push_tape(
            &mut g,
            "migrate",
            "PQ-POOL",
            &mode,
            format!(
                "v1→v2 Turnstile ({}) · {} · {} R1CS constraints",
                mode,
                summary_assets.join(" + "),
                total_r1cs_constraints
            ),
            None,
        );
    }

    Ok(Json(receipt))
}

async fn handle_launch_tokens(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<Vec<LaunchedToken>>, StatusCode> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    g.launchpad.refresh_all_navs();
    let mut list: Vec<LaunchedToken> = g.launchpad.tokens.values().cloned().collect();
    list.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    Ok(Json(list))
}

fn push_tape(
    g: &mut PqBridgeState,
    kind: &str,
    symbol: &str,
    quote_asset: &str,
    summary: String,
    token_id: Option<String>,
) {
    g.next_tape_id += 1;
    let ev = ChainTapeEvent {
        id: g.next_tape_id,
        height: g.height,
        timestamp_sec: now_unix_ms() / 1000,
        kind: kind.to_string(),
        symbol: symbol.to_string(),
        quote_asset: quote_asset.to_string(),
        summary,
        token_id,
    };
    g.chain_tape.insert(0, ev);
    g.chain_tape.truncate(40);
}

async fn handle_chain_tape(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<Vec<ChainTapeEvent>>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.chain_tape.clone()))
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct GovProposalRecord {
    id: u64,
    title: String,
    description: String,
    kind: String,
    created_height: u64,
    created_at_sec: u64,
    proposer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload: Option<serde_json::Value>,
}

#[derive(serde::Deserialize)]
struct CreateGovProposalRequest {
    title: String,
    description: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    proposer: Option<String>,
    #[serde(default)]
    payload: Option<serde_json::Value>,
}

fn default_testnet_gov_proposals() -> BTreeMap<u64, GovProposalRecord> {
    let mut map = BTreeMap::new();
    for (id, title, description, kind) in [
        (
            1u64,
            "Governance Parameter Check",
            "Anonymous voting and on-chain tallying test.",
            "parameter",
        ),
        (
            2u64,
            "Permissionless ERC-20 Bridge v2",
            "Isolated contract-namespaced bridged tokens.",
            "upgrade",
        ),
        (
            3u64,
            "Portfolio Borrow & Lend",
            "Spot-only trade view with loans in Portfolio.",
            "signaling",
        ),
    ] {
        map.insert(
            id,
            GovProposalRecord {
                id,
                title: title.to_string(),
                description: description.to_string(),
                kind: kind.to_string(),
                created_height: 0,
                created_at_sec: 0,
                proposer: "genesis".to_string(),
                payload: None,
            },
        );
    }
    map
}

fn persist_json_atomic_sync(path: &std::path::Path, bytes: &[u8]) {
    if let Err(e) = atomic_write_fsync(path, bytes) {
        tracing::warn!(path = %path.display(), error = %e, "failed atomic JSON persistence");
    }
}

fn persist_pq_dex_positions(g: &PqBridgeState) {
    let map: HashMap<String, String> = g
        .pq_dex_positions
        .iter()
        .map(|(k, v)| (hex::encode(k), hex::encode(v)))
        .collect();
    if let Ok(jb) = serde_json::to_vec(&map) {
        persist_json_atomic_sync(&g.pq_dex_positions_path, &jb);
    }
}

fn persist_closed_dex_reserves(g: &PqBridgeState) {
    if let Ok(jb) = serde_json::to_vec(&g.closed_dex_reserves) {
        persist_json_atomic_sync(&g.closed_dex_reserves_path, &jb);
    }
}

fn load_gov_proposals(path: &std::path::Path) -> BTreeMap<u64, GovProposalRecord> {
    let Ok(bytes) = std::fs::read(path) else {
        return default_testnet_gov_proposals();
    };
    let Ok(list) = serde_json::from_slice::<Vec<GovProposalRecord>>(&bytes) else {
        return default_testnet_gov_proposals();
    };
    let mut map = default_testnet_gov_proposals();
    for p in list {
        map.insert(p.id, p);
    }
    map
}

fn save_gov_proposals(
    path: &std::path::Path,
    proposals: &BTreeMap<u64, GovProposalRecord>,
) -> std::io::Result<()> {
    let list: Vec<&GovProposalRecord> = proposals.values().collect();
    let json = serde_json::to_vec_pretty(&list)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_fsync(path, &json).map_err(std::io::Error::other)?;
    Ok(())
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PersistedGovVoteSnapshot {
    leaf_count: u64,
    edge_hashes: Vec<[u8; 32]>,
    ordered_nfs: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PersistedScopeSnapshotV2 {
    leaf_count: u64,
    edge_hashes: Vec<[u8; 32]>,
    nf_count: usize,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct PersistedGovVoteSnapshotsV2 {
    /// Shared ordered nullifier log (deduplicated across all proposal/LQT snapshots).
    shared_ordered_nfs: Vec<[u8; 32]>,
    scopes: BTreeMap<u64, PersistedScopeSnapshotV2>,
}

fn load_gov_vote_snapshots(path: &std::path::Path) -> PersistedGovVoteSnapshotsV2 {
    let Ok(bytes) = std::fs::read(path) else {
        return PersistedGovVoteSnapshotsV2::default();
    };
    if let Ok(v2) = postcard::from_bytes::<PersistedGovVoteSnapshotsV2>(&bytes) {
        return v2;
    }
    // Backwards-compatible migration from legacy per-scope duplicated format.
    if let Ok(legacy) = postcard::from_bytes::<BTreeMap<u64, PersistedGovVoteSnapshot>>(&bytes) {
        let mut shared: Vec<[u8; 32]> = Vec::new();
        let mut scopes = BTreeMap::new();
        for (scope, snap) in legacy {
            let nf_count = snap.ordered_nfs.len();
            if nf_count > shared.len() {
                shared = snap.ordered_nfs;
            }
            scopes.insert(
                scope,
                PersistedScopeSnapshotV2 {
                    leaf_count: snap.leaf_count,
                    edge_hashes: snap.edge_hashes,
                    nf_count,
                },
            );
        }
        return PersistedGovVoteSnapshotsV2 {
            shared_ordered_nfs: shared,
            scopes,
        };
    }
    PersistedGovVoteSnapshotsV2::default()
}

fn save_gov_vote_snapshots(g: &PqBridgeState) {
    let mut shared_ordered_nfs: Vec<[u8; 32]> = Vec::new();
    let mut scopes: BTreeMap<u64, PersistedScopeSnapshotV2> = BTreeMap::new();
    for (&scope, (leaf_count, edge_hashes)) in &g.pool.gov_registry.snapshot_tree_meta {
        let nf_count = if let Some(t) = g.pool.gov_registry.snapshot_nf_trees.get(&scope) {
            let ord = t.ordered_nullifiers();
            let n = ord.len();
            if n > shared_ordered_nfs.len() {
                shared_ordered_nfs = ord;
            }
            n
        } else {
            0
        };
        scopes.insert(
            scope,
            PersistedScopeSnapshotV2 {
                leaf_count: *leaf_count,
                edge_hashes: edge_hashes.clone(),
                nf_count,
            },
        );
    }
    let payload = PersistedGovVoteSnapshotsV2 {
        shared_ordered_nfs,
        scopes,
    };
    if let Ok(bytes) = postcard::to_allocvec(&payload) {
        let _ = atomic_write_fsync(&g.gov_vote_snapshots_path, &bytes);
    }
}

fn rehydrate_and_ensure_gov_vote_snapshots(
    g: &mut PqBridgeState,
    mainnet_mode: bool,
    is_replicated_p2p: bool,
) {
    let persisted = load_gov_vote_snapshots(&g.gov_vote_snapshots_path);
    let mut imt_cache: BTreeMap<usize, penumbra_pq_pool::IndexedNullifierTree> = BTreeMap::new();
    for (scope, snap) in persisted.scopes {
        let expected_nf_root = g
            .pool
            .gov_registry
            .proposals
            .get(&scope)
            .map(|p| p.snapshot_nf_root)
            .or_else(|| {
                let ep = scope ^ penumbra_pq_pool::tx::LQT_SCOPE_BASE;
                g.pool
                    .gov_registry
                    .lqt_epoch_anchors
                    .get(&ep)
                    .map(|(_, nr, _)| *nr)
            });
        if let Some(exp_nf) = expected_nf_root {
            if snap.nf_count <= persisted.shared_ordered_nfs.len() {
                let imt = imt_cache
                    .entry(snap.nf_count)
                    .or_insert_with(|| {
                        penumbra_pq_pool::IndexedNullifierTree::from_ordered_nullifiers(
                            &persisted.shared_ordered_nfs[..snap.nf_count],
                        )
                    })
                    .clone();
                if imt.root() == exp_nf {
                    g.pool.gov_registry.snapshot_nf_trees.insert(scope, imt);
                    g.pool
                        .gov_registry
                        .snapshot_tree_meta
                        .insert(scope, (snap.leaf_count, snap.edge_hashes));
                }
            }
        }
    }

    let start_h = g.height.max(1);
    g.pool.set_block_height(start_h);
    // In replicated P2P or mainnet mode, never mutate consensus-committed `gov_registry`
    // from local disk state during startup — only rehydrate IMT caches matching committed roots.
    if mainnet_mode || is_replicated_p2p {
        return;
    }
    let mut dirty = false;

    let prop_ids: Vec<u64> = g.gov_proposals.keys().copied().collect();
    for prop_id in prop_ids {
        let registered = g.pool.gov_registry.proposals.contains_key(&prop_id);
        if !registered {
            match g
                .pool
                .register_gov_proposal(prop_id, start_h, start_h.saturating_add(1_000_000), None)
            {
                Ok(s) => {
                    dirty = true;
                    tracing::info!(
                        proposal_id = prop_id,
                        start_height = s.start_height,
                        anchor = %hex::encode(&s.snapshot_anchor[..6]),
                        "registered governance proposal snapshot for shielded voting"
                    );
                }
                Err(e) => {
                    tracing::warn!(proposal_id = prop_id, error = %e, "failed to register gov proposal snapshot");
                }
            }
        }
    }

    let lqt_epoch = g.tournament.current_epoch;
    let lqt_registered = g.pool.gov_registry.lqt_epoch_anchors.contains_key(&lqt_epoch);
    if !lqt_registered {
        let anchor = g.pool.register_lqt_epoch_snapshot(lqt_epoch, start_h);
        dirty = true;
        tracing::info!(
            lqt_epoch,
            start_height = start_h,
            anchor = %hex::encode(&anchor[..6]),
            "registered LQT epoch snapshot for shielded voting"
        );
    }

    if dirty {
        save_gov_vote_snapshots(g);
    }
}

fn build_gov_payload(g: &PqBridgeState) -> serde_json::Value {
    let mut merged = g.gov_proposals.clone();
    let tallies: Vec<serde_json::Value> = g
        .pool
        .gov_tallies
        .iter()
        .map(|(&proposal_id, t)| {
            merged.entry(proposal_id).or_insert_with(|| GovProposalRecord {
                id: proposal_id,
                title: format!("Testnet Proposal #{proposal_id}"),
                description: "Custom on-chain testnet governance tally.".to_string(),
                kind: "signaling".to_string(),
                created_height: 0,
                created_at_sec: 0,
                proposer: "anonymous".to_string(),
                payload: None,
            });
            serde_json::json!({
                "proposal_id": proposal_id,
                "yes": t.yes.to_string(),
                "no": t.no.to_string(),
                "abstain": t.abstain.to_string(),
            })
        })
        .collect();
    let proposals: Vec<serde_json::Value> = merged
        .into_values()
        .map(|p| {
            let mut v = serde_json::to_value(&p).unwrap_or_default();
            if let (Some(obj), Some(snap)) = (
                v.as_object_mut(),
                g.pool.gov_registry.proposals.get(&p.id),
            ) {
                obj.insert(
                    "snapshot_anchor".to_string(),
                    serde_json::json!(hex::encode(snap.snapshot_anchor)),
                );
                obj.insert(
                    "snapshot_nf_root".to_string(),
                    serde_json::json!(hex::encode(snap.snapshot_nf_root)),
                );
                obj.insert("start_height".to_string(), serde_json::json!(snap.start_height));
                obj.insert("end_height".to_string(), serde_json::json!(snap.end_height));
                if let Some((leaf_count, _)) = g.pool.gov_registry.snapshot_tree_meta.get(&p.id) {
                    obj.insert(
                        "snapshot_leaf_count".to_string(),
                        serde_json::json!(leaf_count),
                    );
                }
            }
            v
        })
        .collect();
    serde_json::json!({
        "community_pool_spend_enabled": g.eth_lc.policy.community_pool_spend_enabled,
        "community_pool_balance_uum": g.eth_lc.policy.community_pool_balance_uum,
        "proposals": proposals,
        "tallies": tallies,
        "total_vote_nullifiers": g.pool.used_vote_nullifiers.len(),
    })
}

#[derive(serde::Deserialize)]
struct GovVoteWitnessBucketRequest {
    proposal_id: u64,
    position: u64,
    nf_prefix12: u16,
}

async fn handle_gov_vote_witness_bucket(
    State(st): State<PqHttpState>,
    Json(q): Json<GovVoteWitnessBucketRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if q.nf_prefix12 >= 4096 {
        return Err((
            StatusCode::BAD_REQUEST,
            "nf_prefix12 must be in 0..4096".to_string(),
        ));
    }
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let prop = g
        .pool
        .gov_registry
        .proposals
        .get(&q.proposal_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("unregistered governance proposal #{}", q.proposal_id),
            )
        })?;
    let snap_len = g
        .pool
        .gov_registry
        .snapshot_tree_meta
        .get(&q.proposal_id)
        .map(|(n, _)| *n)
        .unwrap_or(0);
    let path = g
        .pool
        .snapshot_note_witness(q.proposal_id, q.position)
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                format!(
                    "Note at position {} was created after proposal #{} snapshot (leaf_count={snap_len}); only notes delegated before proposal start can vote",
                    q.position, q.proposal_id
                ),
            )
        })?;
    let bucket = g
        .pool
        .snapshot_nf_bucket_12bit(q.proposal_id, q.nf_prefix12)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("snapshot IMT missing for proposal #{}", q.proposal_id),
            )
        })?;
    let path_hex = hex::encode(
        postcard::to_allocvec(&path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encode path: {e:?}")))?,
    );
    let mut nm_bucket_hex = Vec::with_capacity(bucket.len());
    for w in &bucket {
        nm_bucket_hex.push(hex::encode(
            postcard::to_allocvec(w)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encode nm: {e:?}")))?,
        ));
    }
    Ok(Json(serde_json::json!({
        "proposal_id": q.proposal_id,
        "snapshot_anchor": hex::encode(prop.snapshot_anchor),
        "snapshot_nf_root": hex::encode(prop.snapshot_nf_root),
        "path_hex": path_hex,
        "nm_bucket_hex": nm_bucket_hex,
        "start_height": prop.start_height,
        "end_height": prop.end_height,
        "epoch": g.pool.nullifiers.current_epoch,
        "height": g.height,
    })))
}

#[derive(serde::Deserialize)]
struct LqtVoteWitnessBucketRequest {
    epoch: u64,
    position: u64,
    nf_prefix12: u16,
}

async fn handle_lqt_vote_witness_bucket(
    State(st): State<PqHttpState>,
    Json(q): Json<LqtVoteWitnessBucketRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if q.nf_prefix12 >= 4096 {
        return Err((
            StatusCode::BAD_REQUEST,
            "nf_prefix12 must be in 0..4096".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let scope = penumbra_pq_pool::tx::LQT_SCOPE_BASE ^ q.epoch;
    if !st.mainnet_mode
        && !st.is_replicated_p2p
        && q.epoch == g.tournament.current_epoch
        && !g.pool.gov_registry.lqt_epoch_anchors.contains_key(&q.epoch)
    {
        let start_h = g.height.max(1);
        g.pool.register_lqt_epoch_snapshot(q.epoch, start_h);
        save_gov_vote_snapshots(&g);
    }
    let &(snapshot_anchor, snapshot_nf_root, start_height) = g
        .pool
        .gov_registry
        .lqt_epoch_anchors
        .get(&q.epoch)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("unregistered LQT epoch snapshot #{}", q.epoch),
            )
        })?;
    let snap_len = g
        .pool
        .gov_registry
        .snapshot_tree_meta
        .get(&scope)
        .map(|(n, _)| *n)
        .unwrap_or(0);
    let path = g
        .pool
        .snapshot_note_witness(scope, q.position)
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                format!(
                    "Note at position {} was created after LQT epoch #{} snapshot (leaf_count={snap_len})",
                    q.position, q.epoch
                ),
            )
        })?;
    let bucket = g
        .pool
        .snapshot_nf_bucket_12bit(scope, q.nf_prefix12)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("snapshot IMT missing for LQT epoch #{}", q.epoch),
            )
        })?;
    let path_hex = hex::encode(
        postcard::to_allocvec(&path)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encode path: {e:?}")))?,
    );
    let mut nm_bucket_hex = Vec::with_capacity(bucket.len());
    for w in &bucket {
        nm_bucket_hex.push(hex::encode(
            postcard::to_allocvec(w)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("encode nm: {e:?}")))?,
        ));
    }
    Ok(Json(serde_json::json!({
        "epoch_index": q.epoch,
        "snapshot_anchor": hex::encode(snapshot_anchor),
        "snapshot_nf_root": hex::encode(snapshot_nf_root),
        "path_hex": path_hex,
        "nm_bucket_hex": nm_bucket_hex,
        "start_height": start_height,
        "epoch": g.pool.nullifiers.current_epoch,
        "height": g.height,
    })))
}

async fn handle_gov_tallies(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(build_gov_payload(&g)))
}

async fn handle_gov_proposals(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(build_gov_payload(&g)))
}

async fn handle_gov_create_proposal(
    State(st): State<PqHttpState>,
    Json(req): Json<CreateGovProposalRequest>,
) -> std::result::Result<Json<GovProposalRecord>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "HTTP governance proposal registration is disabled in replicated/mainnet mode".to_string(),
        ));
    }
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for governance proposals".to_string(),
        ));
    }
    let title = req.title.trim().to_string();
    let description = req.description.trim().to_string();
    if title.is_empty() || title.chars().count() > 120 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Title must be between 1 and 120 characters".to_string(),
        ));
    }
    if description.is_empty() || description.chars().count() > 4000 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Content must be between 1 and 4000 characters".to_string(),
        ));
    }
    let kind = match req.kind.as_deref().unwrap_or("signaling").trim().to_lowercase().as_str() {
        "parameter" => "parameter",
        "upgrade" => "upgrade",
        "community" => "community",
        _ => "signaling",
    }
    .to_string();
    let proposer = req
        .proposer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(80).collect::<String>())
        .unwrap_or_else(|| "anonymous".to_string());

    if let Some(ref payload) = req.payload {
        match kind.as_str() {
            "upgrade" => {
                let emergency = payload
                    .get("emergency")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if !emergency {
                    if let Some(h) = payload.get("halt_height") {
                        if h.as_u64().unwrap_or(0) == 0 {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "Upgrade halt_height must be > 0 (or set emergency=true)".to_string(),
                            ));
                        }
                    }
                }
            }
            "parameter" => {
                if let Some(changes) = payload.get("changes").and_then(|v| v.as_array()) {
                    if changes.is_empty() {
                        return Err((
                            StatusCode::BAD_REQUEST,
                            "Parameter proposal must include at least one change".to_string(),
                        ));
                    }
                }
            }
            "community" => {
                let action = payload
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("spend");
                if action != "unfreeze" {
                    if let Some(amt) = payload.get("amount").and_then(|v| v.as_f64()) {
                        if !amt.is_finite() || amt <= 0.0 {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "Community spend amount must be > 0".to_string(),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if g.gov_proposals.len() >= MAX_GOV_PROPOSALS {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "governance proposal archive cap reached".to_string(),
        ));
    }
    let max_prop = g.gov_proposals.keys().next_back().copied().unwrap_or(0);
    let max_tally = g.pool.gov_tallies.keys().next_back().copied().unwrap_or(0);
    let next_id = max_prop.max(max_tally).max(3) + 1;
    let rec = GovProposalRecord {
        id: next_id,
        title: title.clone(),
        description,
        kind,
        created_height: g.height,
        created_at_sec: now_unix_ms() / 1000,
        proposer,
        payload: req.payload,
    };
    g.gov_proposals.insert(next_id, rec.clone());
    // Register consensus snapshot anchor (v1-parity shielded voting window) for the new proposal.
    let start_height = g.height.max(1);
    let _ = g.pool.register_gov_proposal(
        next_id,
        start_height,
        start_height.saturating_add(100_000),
        None,
    );
    save_gov_vote_snapshots(&g);
    if let Err(e) = save_gov_proposals(&g.gov_proposals_path, &g.gov_proposals) {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to persist proposal: {e}"),
        ));
    }
    push_tape(
        &mut g,
        "gov",
        "UM",
        "governance",
        format!("Proposal #{next_id}: {title}"),
        None,
    );
    Ok(Json(rec))
}

#[derive(serde::Deserialize)]
struct EthBootstrapRequest {
    trusted_block_root_hex: String,
    bootstrap: penumbra_consensus_simplex::eth_light_client::LightClientBootstrap,
    #[serde(default)]
    execution_header_rlp_hex: Option<String>,
}

#[derive(serde::Deserialize)]
struct EthUpdateRequest {
    update: penumbra_consensus_simplex::eth_light_client::LightClientUpdate,
    #[serde(default)]
    execution_headers_rlp_hex: Vec<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct EthProveDepositRequest {
    #[serde(default)]
    beacon_slot: Option<u64>,
    block_number: u64,
    #[serde(default)]
    execution_headers_rlp_hex: Vec<String>,
    tx_index: u64,
    receipt_proof_hex: Vec<String>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct EthRegisterClaimRequest {
    recipient_pq_addr: String,
}

fn decode_hex_bytes(s: &str) -> std::result::Result<Vec<u8>, (StatusCode, String)> {
    let t = s.trim();
    let stripped = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    hex::decode(stripped).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid hex: {e}")))
}

fn eth_decode_hex_32(s: &str) -> std::result::Result<[u8; 32], (StatusCode, String)> {
    let bytes = decode_hex_bytes(s)?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| (StatusCode::BAD_REQUEST, format!("expected 32 bytes, got {}", v.len())))
}

fn push_encrypted_note_memo(
    g: &mut PqBridgeState,
    denom: &str,
    note: &penumbra_pq_pool::PqNote,
    position: u64,
) {
    push_encrypted_note_memo_with_ek(g, denom, note, position, None);
}

const MAX_ENCRYPTED_NOTES: usize = 20_000;

fn cap_encrypted_notes(notes: &mut Vec<PqEncryptedNoteEntry>) {
    if notes.len() > MAX_ENCRYPTED_NOTES {
        let excess = notes.len() - MAX_ENCRYPTED_NOTES;
        notes.drain(0..excess);
    }
}

fn load_rollup_exec_proofs(
    path: &std::path::Path,
) -> Result<BTreeMap<u64, (Vec<[u8; 32]>, penumbra_consensus_simplex::QmdbInclusionProof)>> {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s)
            .with_context(|| format!("parse corrupt rollup_exec_proofs at {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e).with_context(|| format!("read rollup_exec_proofs at {}", path.display())),
    }
}

fn flush_rollup_exec_proofs_off_lock(bridge: &Arc<Mutex<PqBridgeState>>) {
    let write_lock = match bridge.lock() {
        Ok(g) => g.rollup_exec_proofs_write_lock.clone(),
        Err(_) => return,
    };
    let _write_guard = match write_lock.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let pending = bridge.lock().ok().and_then(|mut g| {
        if !g.rollup_exec_proofs_dirty {
            return None;
        }
        let bytes = serde_json::to_vec(&g.rollup_exec_proofs).ok()?;
        let path = g.rollup_exec_proofs_path.clone();
        g.rollup_exec_proofs_dirty = false;
        Some((path, bytes))
    });
    if let Some((path, bytes)) = pending {
        if let Err(e) = atomic_write_fsync(&path, &bytes) {
            if let Ok(mut g) = bridge.lock() {
                g.rollup_exec_proofs_dirty = true;
            }
            tracing::error!(path = %path.display(), error = %e, "failed to persist rollup_exec_proofs; dirty flag restored");
        }
    }
}

fn flush_encrypted_notes_off_lock(st: &PqHttpState) {
    let write_lock = match st.bridge.lock() {
        Ok(g) => g.encrypted_notes_write_lock.clone(),
        Err(_) => return,
    };
    let _write_guard = match write_lock.lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    let pending = st.bridge.lock().ok().and_then(|mut g| {
        if !g.encrypted_notes_dirty {
            return None;
        }
        let bytes = serde_json::to_vec(&g.encrypted_notes).ok()?;
        let path = g.encrypted_notes_path.clone();
        g.encrypted_notes_dirty = false;
        Some((path, bytes))
    });
    if let Some((path, bytes)) = pending {
        if let Err(e) = atomic_write_fsync(&path, &bytes) {
            if let Ok(mut g) = st.bridge.lock() {
                g.encrypted_notes_dirty = true;
            }
            tracing::warn!(error = %e, "failed to persist encrypted_notes; dirty flag restored");
        }
    }
}

fn push_encrypted_note_memo_with_ek(
    g: &mut PqBridgeState,
    denom: &str,
    note: &penumbra_pq_pool::PqNote,
    position: u64,
    recipient_ek_hex: Option<&str>,
) {
    let Ok(note_raw) = postcard::to_allocvec(note) else {
        return;
    };
    let Ok(payload) = serde_json::to_vec(&serde_json::json!({
        "denom": denom,
        "note_hex": hex::encode(note_raw),
    })) else {
        return;
    };
    let cm = note.commitment();
    // Require ML-KEM-768 P2K2 recipient encapsulation key; never fall back to publicly
    // derivable `address_memo_key` which breaks shielded note confidentiality.
    let memo_bytes = if let Some(ek_hex) = recipient_ek_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let Ok(ek_raw) = hex::decode(ek_hex) else {
            return;
        };
        let Ok(ek_arr): Result<[u8; penumbra_pq_pool::MLKEM768_EK_BYTES], _> = ek_raw.try_into()
        else {
            return;
        };
        let Ok(env) = penumbra_pq_pool::PqKemEncryptedMemo::encrypt_to_ek_v2(
            &ek_arr,
            penumbra_pq_pool::DaMemoTier::Extended2048,
            &payload,
            &cm,
        ) else {
            return;
        };
        let Ok(wire) = env.to_v2_envelope_bytes() else {
            return;
        };
        wire
    } else {
        return;
    };
    g.encrypted_notes.push(PqEncryptedNoteEntry {
        position,
        height: g.height,
        commitment_hex: hex::encode(cm),
        memo_hex: hex::encode(memo_bytes),
    });
    cap_encrypted_notes(&mut g.encrypted_notes);
    g.encrypted_notes_dirty = true;
}

struct InteropMintRequest<'a> {
    chain_id: u64,
    proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId,
    recipient: &'a str,
    denom: &'a str,
    amount_base: u64,
    rseed_domain: &'a [u8],
    rseed_input: &'a [u8],
}

/// **Single compiler-enforced Interop Manhole.**
/// Every external bridge/light-client handler MUST mint through this function.
/// Validates `PqAddress`, origin allowlist, global nullifier uniqueness, `wUM` export backing,
/// supply cap, and rolling epoch velocity breaker **before** mutating a single byte of pool state.
fn mint_via_interop_turnstile(
    g: &mut PqBridgeState,
    req: InteropMintRequest<'_>,
) -> std::result::Result<(Option<u64>, Option<String>, String), (StatusCode, String)> {
    use penumbra_consensus_simplex::interop_turnstile::InteropTurnstileError;
    let pq_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(req.recipient.trim())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid recipient/filler penumbra2_ address".to_string(),
            )
        })?;
    let current_epoch = g.pool.nullifiers.current_epoch;
    let nf_hex = match g.interop_turnstile.validate_inbound(
        req.chain_id,
        req.denom,
        req.amount_base,
        &req.proof_id,
        current_epoch,
    ) {
        Ok(nf) => nf,
        Err(e @ (InteropTurnstileError::VelocityCapExceeded { .. } | InteropTurnstileError::SupplyCapExceeded { .. })) => {
            g.interop_turnstile
                .trip_bucket_breaker(req.chain_id, req.denom, e.to_string());
            if let Err(e) = g.interop_turnstile.save(&g.interop_turnstile_path) {
        tracing::error!(error = %e, "failed to persist interop_turnstile");
    }
            return Err((StatusCode::TOO_MANY_REQUESTS, format!("InteropTurnstile breaker tripped: {e}")));
        }
        Err(e @ InteropTurnstileError::DuplicateNullifier(_)) => {
            return Err((StatusCode::CONFLICT, e.to_string()));
        }
        Err(e @ InteropTurnstileError::BreakerTripped { .. } | e @ InteropTurnstileError::ChainPaused(_)) => {
            return Err((StatusCode::FORBIDDEN, e.to_string()));
        }
        Err(e) => {
            return Err((StatusCode::BAD_REQUEST, e.to_string()));
        }
    };
    let qmdb_nf_key = format!("interop/nf/{nf_hex}").into_bytes();
    if g.evm_qmdb.get(&qmdb_nf_key).is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("duplicate global interop deposit nullifier in QMDB: {nf_hex}"),
        ));
    }

    let rseed = blake3_hash(req.rseed_domain, req.rseed_input);
    let note =
        penumbra_pq_pool::PqNote::new(asset_id_from_denom(req.denom), req.amount_base, pq_addr, rseed);
    let pos = g
        .pool
        .insert_bridge_note_commitment(note.commitment())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("pq pool insert failed: {e}")))?;
    g.interop_turnstile
        .commit_inbound(req.chain_id, req.denom, req.amount_base, &nf_hex, current_epoch)
        .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    let _ = g.evm_qmdb.put(
        qmdb_nf_key,
        format!("{}:{}:{}", req.chain_id, req.denom, req.amount_base).into_bytes(),
    );
    if let Err(e) = g.interop_turnstile.save(&g.interop_turnstile_path) {
        tracing::error!(error = %e, "failed to persist interop_turnstile");
    }
    push_encrypted_note_memo(g, req.denom, &note, pos);
    let note_hex = postcard::to_allocvec(&note).ok().map(hex::encode);
    Ok((Some(pos), note_hex, nf_hex))
}

async fn handle_interop_turnstile_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let ts = &g.interop_turnstile;
    Ok(Json(serde_json::json!({
        "total_claimed_nullifiers": ts.claimed_nullifiers.len(),
        "paused_chains": ts.paused_chains,
        "exported_um_by_chain": ts.exported_um_by_chain,
        "buckets": ts.buckets,
    })))
}

fn commit_relayer_reward_tx(
    g: &mut PqBridgeState,
    relayer_addr: &str,
    evm_chain_id: u64,
    slot_or_seq: u64,
    proof_hash: [u8; 32],
    amount_um: u64,
    rseed_domain: &[u8],
    rseed_input: &[u8],
    mainnet_mode: bool,
) -> std::result::Result<(Option<u64>, Option<String>, u64, u64), (StatusCode, String)> {
    let Some(pq_addr) = penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr.trim()) else {
        return Ok((None, None, 0, 0));
    };
    let um_asset = asset_id_from_denom("upenumbra");
    let rseed = blake3_hash(rseed_domain, rseed_input);
    let note = penumbra_pq_pool::PqNote::new(um_asset, amount_um, pq_addr, rseed);
    let dummy_sk = PqSpendKey::from_seed([0u8; 32]);
    let prover = PqTxProver::with_profile(g.pool.min_security_profile);
    let plan = PqTransactionPlan {
        epoch: g.pool.nullifiers.current_epoch,
        spends: vec![],
        outputs: vec![note.clone()],
        swaps: vec![],
        external_flows: vec![penumbra_pq_pool::ExternalValueFlow::RelayerReward {
            evm_chain_id,
            slot_or_seq,
            proof_hash,
            um_asset_id: um_asset,
            amount_um,
        }],
    };
    let anchor = g.pool.state_tree.root();
    let t0 = std::time::Instant::now();
    let (tx, _prove_metrics) = prover
        .prove_tx_with_witnesses(&plan, anchor, &[], &dummy_sk)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("relayer reward R1CS prove failed: {e}"),
            )
        })?;
    let prove_ms = t0.elapsed().as_millis() as u64;

    g.pool.authorize_relayer_proof(proof_hash, amount_um);
    let mut policy = if mainnet_mode {
        penumbra_pq_pool::TxApplyPolicy::mainnet()
    } else {
        penumbra_pq_pool::TxApplyPolicy::devnet()
    };
    policy.min_security_profile = g.pool.min_security_profile;
    let pos_before = g.pool.state_tree.len();
    let t1 = std::time::Instant::now();
    let apply_res = g.pool.apply_tx_with_policy(&tx, policy);
    let verify_ms = t1.elapsed().as_millis() as u64;
    if let Err(e) = apply_res {
        g.pool.authorized_relayer_proofs.remove(&proof_hash);
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("relayer reward R1CS apply failed: {e}"),
        ));
    }
    let note_hex = postcard::to_allocvec(&note).ok().map(hex::encode);
    Ok((Some(pos_before), note_hex, prove_ms, verify_ms))
}

async fn handle_eth_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<EthRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for register-claim".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let digest_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.eth_lc.recipient_hints)?;
    g.eth_lc
        .save(&g.eth_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "recipient_sha256_hex": digest_hex,
    })))
}

async fn handle_eth_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let lc = &g.eth_lc;
    let client_json = lc.client.as_ref().map(|c| {
        let latest = c.latest_execution_block();
        serde_json::json!({
            "chain_id": c.chain_id,
            "finalized_slot": c.finalized_slot,
            "finalized_period": penumbra_consensus_simplex::eth_light_client::sync_committee_period(c.finalized_slot),
            "finalized_beacon_root": format!("0x{}", hex::encode(c.finalized_beacon_root)),
            "finalized_execution_hash": format!("0x{}", hex::encode(c.finalized_execution_hash)),
            "finalized_execution_block": latest.map(|h| h.block_number),
            "has_next_sync_committee": c.next_sync_committee.is_some(),
            "verified_headers_count": c.verified_execution_headers.len(),
        })
    });
    Ok(Json(serde_json::json!({
        "bootstrapped": lc.client.is_some(),
        "chain_id": penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID,
        "client": client_json,
        "policy": lc.policy,
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "total_paid_uum": lc.total_paid_uum,
        "last_paid_slot": lc.last_paid_slot,
        "budget_epoch": lc.budget_epoch,
        "epoch_spent_uum": lc.epoch_spent_uum,
    })))
}

async fn handle_eth_bootstrap(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EthBootstrapRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let trusted_root = eth_decode_hex_32(&req.trusted_block_root_hex)?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if g.eth_lc.client.is_some() {
        return Err((
            StatusCode::CONFLICT,
            "Ethereum light client is already bootstrapped".to_string(),
        ));
    }
    let mut state = penumbra_consensus_simplex::eth_light_client::EthLightClientState::bootstrap(
        trusted_root,
        &req.bootstrap,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let slot = state.finalized_slot;
    let exec_hash = format!("0x{}", hex::encode(state.finalized_execution_hash));
    if let Some(rlp_hex) = req
        .execution_header_rlp_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let rlp = decode_hex_bytes(rlp_hex)?;
        state
            .register_execution_headers(slot, &[rlp])
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("bootstrap execution header: {e}")))?;
    }
    let finalized_exec_block = state.latest_execution_block().map(|h| h.block_number);
    g.eth_lc.client = Some(state);
    g.eth_lc.total_verified_headers = g.eth_lc.total_verified_headers.saturating_add(1);
    g.eth_lc
        .save(&g.eth_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    push_tape(
        &mut g,
        "bridge",
        "ETH.sep",
        "sepolia-lc",
        format!("Sepolia Beacon LC bootstrapped at slot #{slot}"),
        None,
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "finalized_slot": slot,
        "finalized_period": penumbra_consensus_simplex::eth_light_client::sync_committee_period(slot),
        "finalized_execution_hash": exec_hash,
        "finalized_execution_block": finalized_exec_block,
    })))
}

async fn handle_eth_update(
    State(st): State<PqHttpState>,
    Json(req): Json<EthUpdateRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded".to_string(),
        ));
    }
    let rlp_headers: Vec<Vec<u8>> = req
        .execution_headers_rlp_hex
        .iter()
        .map(|h| decode_hex_bytes(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let adv = {
        let client = g.eth_lc.client.as_mut().ok_or_else(|| {
            (StatusCode::PRECONDITION_REQUIRED, "Ethereum light client not bootstrapped".to_string())
        })?;
        // Validate both the beacon update and execution headers on a clone so failed
        // header validation never leaves g.eth_lc.client partially mutated.
        let mut staged = client.clone();
        let adv = staged
            .apply_update(&req.update)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        if !rlp_headers.is_empty() {
            staged
                .register_execution_headers(adv.finalized_slot, &rlp_headers)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        *client = staged;
        adv
    };
    g.eth_lc.total_verified_headers = g.eth_lc.total_verified_headers.saturating_add(1);

    let current_epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let (bounty_uum, bounty_pq_position, bounty_note_hex, bounty_prove_ms, bounty_verify_ms) =
        if !st.is_replicated_p2p
            && !relayer_addr.is_empty()
            && adv.slot_advanced
            && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
        {
            let prev_balance = g.eth_lc.policy.community_pool_balance_uum;
            let prev_epoch_spent = g.eth_lc.epoch_spent_uum;
            let prev_total_paid = g.eth_lc.total_paid_uum;
            let prev_last_paid_slot = g.eth_lc.last_paid_slot;
            let bounty = g
                .eth_lc
                .award_header_bounty(adv.finalized_slot, adv.period_rotated, current_epoch);
            if bounty > 0 {
                let mut ph_in = Vec::with_capacity(40);
                ph_in.extend_from_slice(&adv.finalized_slot.to_le_bytes());
                ph_in.extend_from_slice(&adv.finalized_execution_hash);
                let proof_hash = blake3_hash(b"penumbra2-eth-lc-header-proof-v1", &ph_in);
                match commit_relayer_reward_tx(
                    &mut g,
                    relayer_addr,
                    penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID,
                    adv.finalized_slot,
                    proof_hash,
                    bounty,
                    b"penumbra2-eth-lc-bounty-v1",
                    format!("{}:{relayer_addr}", adv.finalized_slot).as_bytes(),
                    st.mainnet_mode,
                ) {
                    Ok((pos, note_hex, prove_ms, verify_ms)) => {
                        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
                            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
                        }
                        (bounty, pos, note_hex, prove_ms, verify_ms)
                    }
                    Err(err) => {
                        g.eth_lc.policy.community_pool_balance_uum = prev_balance;
                        g.eth_lc.epoch_spent_uum = prev_epoch_spent;
                        g.eth_lc.total_paid_uum = prev_total_paid;
                        g.eth_lc.last_paid_slot = prev_last_paid_slot;
                        tracing::warn!(error = ?err, "non-fatal Sepolia header relayer bounty failed; keeping recorded header");
                        (0, None, None, 0, 0)
                    }
                }
            } else {
                (0, None, None, 0, 0)
            }
        } else {
            (0, None, None, 0, 0)
        };

    let latest_exec_block = g
        .eth_lc
        .client
        .as_ref()
        .and_then(|c| c.latest_execution_block())
        .map(|h| h.block_number);

    g.eth_lc
        .save(&g.eth_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    push_tape(
        &mut g,
        "bridge",
        "ETH.sep",
        "sepolia-lc",
        format!(
            "Sepolia Beacon LC -> slot #{} ({}/512 BLS, bounty {} UM)",
            adv.finalized_slot,
            adv.participants,
            bounty_uum as f64 / 1_000_000.0
        ),
        None,
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "finalized_slot": adv.finalized_slot,
        "finalized_execution_hash": format!("0x{}", hex::encode(adv.finalized_execution_hash)),
        "finalized_execution_block": latest_exec_block,
        "participants": adv.participants,
        "period_rotated": adv.period_rotated,
        "bounty_uum": bounty_uum,
        "bounty_pq_position": bounty_pq_position,
        "bounty_note_hex": bounty_note_hex,
        "bounty_prove_ms": bounty_prove_ms,
        "bounty_verify_ms": bounty_verify_ms,
        "verified_by": "sepolia-beacon-bls12381+relayer-reward-r1cs",
    })))
}

async fn handle_eth_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<EthProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(
        penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault_bytes = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rlp_headers: Vec<Vec<u8>> = req
        .execution_headers_rlp_hex
        .iter()
        .map(|h| decode_hex_bytes(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let proof_nodes: Vec<Vec<u8>> = req
        .receipt_proof_hex
        .iter()
        .map(|h| decode_hex_bytes(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let verified_header = {
        let client = g.eth_lc.client.as_mut().ok_or_else(|| {
            (StatusCode::PRECONDITION_REQUIRED, "Ethereum light client not bootstrapped".to_string())
        })?;
        if !rlp_headers.is_empty() {
            let slot = req.beacon_slot.unwrap_or(client.finalized_slot);
            client
                .register_execution_headers(slot, &rlp_headers)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        client
            .verified_execution_headers
            .get(&req.block_number)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!(
                        "execution block #{} is not yet verified under Beacon finality",
                        req.block_number
                    ),
                )
            })?
    };

    let log = penumbra_consensus_simplex::eth_mpt::verify_receipt_deposit_proof(
        verified_header.receipts_root,
        req.tx_index,
        &proof_nodes,
        vault_bytes,
        penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("MPT receipt proof failed: {e}")))?;

    let recip_hex = hex::encode(log.recipient_sha256);
    let recipient = match req
        .recipient_pq_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_string(),
        None => g
            .eth_lc
            .recipient_hints
            .get(&recip_hex)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "recipient_pq_addr required (or pre-register via POST /bridge/eth/register-claim)"
                        .to_string(),
                )
            })?,
    };

    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, recipient.as_bytes());
    let want_recip: [u8; 32] = hasher.finalize().into();
    if log.recipient_sha256 != want_recip {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit recipientPqAddr hash does not match recipient_pq_addr".to_string(),
        ));
    }

    let qmdb_key = format!("ibcv2/eth-proof-deposits/11155111/{}", log.nonce).into_bytes();
    if g.eth_lc.claimed_deposit_nonces.contains(&log.nonce) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("deposit nonce {} already claimed", log.nonce),
        ));
    }

    let denom = penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(
        penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID,
        log.token,
    );
    let amount_micro = penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(
        log.amount_raw,
        log.token_decimals,
    )
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "deposit amount is 0 or overflows u64 micro units".to_string(),
        )
    })?;
    let denom = denom.as_str();

    let cur_height = g.height;
    let eth_cid = penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID;
    let fast_filler = {
        let key = format!("{eth_cid}:{}", log.nonce);
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == log.recipient_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    };
    if g.fast_bridge.is_in_flight(eth_cid, log.nonce) {
        return Err((
            StatusCode::CONFLICT,
            "fast-bridge fill is currently in flight for this deposit".to_string(),
        ));
    }
    let mint_to = fast_filler.as_deref().unwrap_or(&recipient);
    let (pq_position, pq_note_hex, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id: eth_cid,
            proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                vault: vault_bytes,
                nonce: log.nonce,
            },
            recipient: mint_to,
            denom,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-eth-mpt-deposit-v1",
            rseed_input: format!("11155111:{}:{denom}", log.nonce).as_bytes(),
        },
    )?;
    let fast_filler = g.fast_bridge.resolve_canonical_settlement(
        eth_cid,
        log.nonce,
        denom,
        amount_micro,
        log.recipient_sha256,
        cur_height,
    );
    g.eth_lc.claimed_deposit_nonces.insert(log.nonce);
    g.eth_lc.total_verified_deposits = g.eth_lc.total_verified_deposits.saturating_add(1);
    let _ = g.evm_qmdb.put(
        qmdb_key,
        format!("{denom}:{amount_micro}:{recipient}").into_bytes(),
    );
    let qmdb_root = g
        .evm_qmdb
        .commit()
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "evm_qmdb commit failed after committed deposit mint");
            g.evm_qmdb.root()
        });
    if fast_filler.is_some() {
        let _ = g.fast_bridge.save(&g.fast_bridge_path);
    }

    let current_epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let (bounty_uum, bounty_pq_position, bounty_note_hex, bounty_prove_ms, bounty_verify_ms) =
        if !st.is_replicated_p2p
            && !relayer_addr.is_empty()
            && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
        {
            let prev_balance = g.eth_lc.policy.community_pool_balance_uum;
            let prev_epoch_spent = g.eth_lc.epoch_spent_uum;
            let prev_total_paid = g.eth_lc.total_paid_uum;
            let bounty = g.eth_lc.award_packet_bounty(current_epoch);
            if bounty > 0 {
                let mut ph_in = Vec::with_capacity(48);
                ph_in.extend_from_slice(&req.block_number.to_le_bytes());
                ph_in.extend_from_slice(&log.nonce.to_le_bytes());
                ph_in.extend_from_slice(&verified_header.receipts_root);
                let proof_hash = blake3_hash(b"penumbra2-eth-mpt-deposit-proof-v1", &ph_in);
                match commit_relayer_reward_tx(
                    &mut g,
                    relayer_addr,
                    penumbra_consensus_simplex::eth_light_client::SEPOLIA_CHAIN_ID,
                    log.nonce | (1u64 << 62),
                    proof_hash,
                    bounty,
                    b"penumbra2-eth-pkt-bounty-v1",
                    format!("{}:{relayer_addr}", log.nonce).as_bytes(),
                    st.mainnet_mode,
                ) {
                    Ok((pos, note_hex, prove_ms, verify_ms)) => {
                        (bounty, pos, note_hex, prove_ms, verify_ms)
                    }
                    Err(err) => {
                        g.eth_lc.policy.community_pool_balance_uum = prev_balance;
                        g.eth_lc.epoch_spent_uum = prev_epoch_spent;
                        g.eth_lc.total_paid_uum = prev_total_paid;
                        tracing::warn!(error = ?err, "non-fatal Sepolia deposit relayer bounty failed; keeping committed deposit mint");
                        (0, None, None, 0, 0)
                    }
                }
            } else {
                (0, None, None, 0, 0)
            }
        } else {
            (0, None, None, 0, 0)
        };

    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.eth_lc
        .save(&g.eth_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    push_tape(
        &mut g,
        "bridge",
        denom,
        "sepolia-mpt",
        format!(
            "Proven Sepolia deposit #{}: {} {denom} (block #{})",
            log.nonce,
            amount_micro as f64 / 1_000_000.0,
            req.block_number
        ),
        None,
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "nonce": log.nonce,
        "block_number": req.block_number,
        "asset": denom,
        "amount_micro": amount_micro,
        "recipient_pq_addr": recipient,
        "pq_position": pq_position,
        "pq_note_hex": pq_note_hex,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "bounty_uum": bounty_uum,
        "bounty_pq_position": bounty_pq_position,
        "bounty_note_hex": bounty_note_hex,
        "bounty_prove_ms": bounty_prove_ms,
        "bounty_verify_ms": bounty_verify_ms,
        "fast_fill_settled_to": fast_filler,
        "verified_by": "sepolia-beacon-bls12381+keccak-mpt+relayer-reward-r1cs",
    })))
}

#[derive(serde::Deserialize)]
struct BscBootstrapRequest {
    trusted_block_hash_hex: String,
    epoch_header_rlp_hex: String,
    #[serde(default)]
    epoch_length: Option<u64>,
    #[serde(default)]
    force: bool,
}

#[derive(serde::Deserialize)]
struct BscUpdateRequest {
    attestation_header_rlp_hex: String,
    finalized_source_header_rlp_hex: String,
    #[serde(default)]
    ancestor_headers_rlp_hex: Vec<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct BscProveDepositRequest {
    #[serde(default)]
    anchor_block_number: Option<u64>,
    block_number: u64,
    #[serde(default)]
    ancestor_headers_rlp_hex: Vec<String>,
    tx_index: u64,
    receipt_proof_hex: Vec<String>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

async fn handle_bsc_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let lc = &g.bsc_lc;
    Ok(Json(serde_json::json!({
        "bootstrapped": lc.client.is_some(),
        "chain_id": penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID,
        "client": lc.client.as_ref().map(|c| c.summary_json()),
        "policy": lc.policy,
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "total_paid_uum": lc.total_paid_uum,
        "last_paid_block": lc.last_paid_block,
        "budget_epoch": lc.budget_epoch,
        "epoch_spent_uum": lc.epoch_spent_uum,
    })))
}

async fn handle_bsc_bootstrap(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<BscBootstrapRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let trusted_hash = eth_decode_hex_32(&req.trusted_block_hash_hex)?;
    let epoch_header_rlp = decode_hex_bytes(&req.epoch_header_rlp_hex)?;
    let epoch_length = req
        .epoch_length
        .unwrap_or(penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_EPOCH_LENGTH);
    let state = penumbra_consensus_simplex::bsc_light_client::BscLightClientState::bootstrap(
        &epoch_header_rlp,
        trusted_hash,
        epoch_length,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if let Some(existing) = g.bsc_lc.client.as_ref() {
        let can_catch_up = req.force
            && epoch_length == penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_EPOCH_LENGTH
            && state.current_epoch > existing.current_epoch;
        if !can_catch_up {
            return Err((
                StatusCode::CONFLICT,
                "BSC light client already bootstrapped".to_string(),
            ));
        }
    }
    let summary = state.summary_json();
    g.bsc_lc.client = Some(state);
    g.bsc_lc.total_verified_headers = g.bsc_lc.total_verified_headers.saturating_add(1);
    g.bsc_lc
        .save(&g.bsc_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "client": summary,
    })))
}

async fn handle_bsc_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<EthRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for register-claim".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let digest_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.bsc_lc.recipient_hints)?;
    g.bsc_lc
        .save(&g.bsc_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "recipient_sha256_hex": digest_hex,
    })))
}

async fn handle_bsc_update(
    State(st): State<PqHttpState>,
    Json(req): Json<BscUpdateRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded".to_string(),
        ));
    }
    let att_rlp = decode_hex_bytes(&req.attestation_header_rlp_hex)?;
    let src_rlp = decode_hex_bytes(&req.finalized_source_header_rlp_hex)?;
    let ancestors: Vec<Vec<u8>> = req
        .ancestor_headers_rlp_hex
        .iter()
        .map(|h| decode_hex_bytes(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let adv = {
        let client = g.bsc_lc.client.as_mut().ok_or_else(|| {
            (
                StatusCode::PRECONDITION_REQUIRED,
                "BSC light client not bootstrapped".to_string(),
            )
        })?;
        client
            .apply_finality_update(&att_rlp, &src_rlp, &ancestors)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    g.bsc_lc.total_verified_headers = g.bsc_lc.total_verified_headers.saturating_add(1);

    let current_epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let (bounty_uum, bounty_pq_position, bounty_note_hex, bounty_prove_ms, bounty_verify_ms) =
        if !st.is_replicated_p2p
            && !relayer_addr.is_empty()
            && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
        {
            let prev_balance = g.bsc_lc.policy.community_pool_balance_uum;
            let prev_epoch_spent = g.bsc_lc.epoch_spent_uum;
            let prev_total_paid = g.bsc_lc.total_paid_uum;
            let prev_last_paid_block = g.bsc_lc.last_paid_block;
            let bounty = g
                .bsc_lc
                .award_header_bounty(adv.finalized_number, adv.epoch_rotated, current_epoch);
            if bounty > 0 {
                let mut ph_in = Vec::with_capacity(40);
                ph_in.extend_from_slice(&adv.finalized_number.to_le_bytes());
                ph_in.extend_from_slice(&adv.finalized_hash);
                let proof_hash = blake3_hash(b"penumbra2-bsc-lc-header-proof-v1", &ph_in);
                match commit_relayer_reward_tx(
                    &mut g,
                    relayer_addr,
                    penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID,
                    adv.finalized_number,
                    proof_hash,
                    bounty,
                    b"penumbra2-bsc-lc-bounty-v1",
                    format!("{}:{relayer_addr}", adv.finalized_number).as_bytes(),
                    st.mainnet_mode,
                ) {
                    Ok((pos, note_hex, prove_ms, verify_ms)) => {
                        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
                            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
                        }
                        (bounty, pos, note_hex, prove_ms, verify_ms)
                    }
                    Err(err) => {
                        g.bsc_lc.policy.community_pool_balance_uum = prev_balance;
                        g.bsc_lc.epoch_spent_uum = prev_epoch_spent;
                        g.bsc_lc.total_paid_uum = prev_total_paid;
                        g.bsc_lc.last_paid_block = prev_last_paid_block;
                        tracing::warn!(error = ?err, "non-fatal BSC header relayer bounty failed; keeping recorded header");
                        (0, None, None, 0, 0)
                    }
                }
            } else {
                (0, None, None, 0, 0)
            }
        } else {
            (0, None, None, 0, 0)
        };

    g.bsc_lc
        .save(&g.bsc_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    push_tape(
        &mut g,
        "bridge",
        "BNB.test",
        "bsc-lc",
        format!(
            "BSC Parlia LC -> block #{} ({}/{} BLS, bounty {} UM)",
            adv.finalized_number,
            adv.participants,
            adv.total_validators,
            bounty_uum as f64 / 1_000_000.0
        ),
        None,
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "finalized_number": adv.finalized_number,
        "finalized_hash": format!("0x{}", hex::encode(adv.finalized_hash)),
        "finalized_receipts_root": format!("0x{}", hex::encode(adv.finalized_receipts_root)),
        "participants": adv.participants,
        "total_validators": adv.total_validators,
        "epoch_rotated": adv.epoch_rotated,
        "bounty_uum": bounty_uum,
        "bounty_pq_position": bounty_pq_position,
        "bounty_note_hex": bounty_note_hex,
        "bounty_prove_ms": bounty_prove_ms,
        "bounty_verify_ms": bounty_verify_ms,
        "verified_by": "bsc-parlia-bep126-bls12381+relayer-reward-r1cs",
    })))
}

async fn handle_bsc_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<BscProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(
        penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault_bytes = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let ancestors: Vec<Vec<u8>> = req
        .ancestor_headers_rlp_hex
        .iter()
        .map(|h| decode_hex_bytes(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let proof_nodes: Vec<Vec<u8>> = req
        .receipt_proof_hex
        .iter()
        .map(|h| decode_hex_bytes(h))
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let verified_header = {
        let client = g.bsc_lc.client.as_mut().ok_or_else(|| {
            (
                StatusCode::PRECONDITION_REQUIRED,
                "BSC light client not bootstrapped".to_string(),
            )
        })?;
        if !ancestors.is_empty() {
            let anchor = req.anchor_block_number.unwrap_or(client.finalized_number);
            client
                .register_ancestor_headers(anchor, &ancestors)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        }
        client
            .verified_headers
            .get(&req.block_number)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!(
                        "BSC block #{} is not yet verified under BEP-126 finality",
                        req.block_number
                    ),
                )
            })?
    };

    let log = penumbra_consensus_simplex::eth_mpt::verify_receipt_deposit_proof(
        verified_header.receipts_root,
        req.tx_index,
        &proof_nodes,
        vault_bytes,
        penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("BSC MPT receipt proof failed: {e}")))?;

    let recip_hex = hex::encode(log.recipient_sha256);
    let recipient = match req
        .recipient_pq_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_string(),
        None => g
            .bsc_lc
            .recipient_hints
            .get(&recip_hex)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "recipient_pq_addr required (or pre-register via POST /bridge/bsc/register-claim)"
                        .to_string(),
                )
            })?,
    };

    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, recipient.as_bytes());
    let want_recip: [u8; 32] = hasher.finalize().into();
    if log.recipient_sha256 != want_recip {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit recipientPqAddr hash does not match recipient_pq_addr".to_string(),
        ));
    }

    let qmdb_key = format!("ibcv2/bsc-proof-deposits/97/{}", log.nonce).into_bytes();
    if g.bsc_lc.claimed_deposit_nonces.contains(&log.nonce) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("BSC deposit nonce {} already claimed", log.nonce),
        ));
    }

    let denom = penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(
        penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID,
        log.token,
    );
    let amount_micro = penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(
        log.amount_raw,
        log.token_decimals,
    )
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "deposit amount is 0 or overflows u64 micro units".to_string(),
        )
    })?;
    let denom = denom.as_str();

    let cur_height = g.height;
    let bsc_cid = penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID;
    if g.fast_bridge.is_in_flight(bsc_cid, log.nonce) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "BSC deposit nonce {} has a fast-bridge fill in flight; retry shortly",
                log.nonce
            ),
        ));
    }
    let fast_filler = {
        let key = format!("{bsc_cid}:{}", log.nonce);
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == log.recipient_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    };
    let mint_to = fast_filler.as_deref().unwrap_or(&recipient);
    let (pq_position, pq_note_hex, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id: bsc_cid,
            proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                vault: vault_bytes,
                nonce: log.nonce,
            },
            recipient: mint_to,
            denom,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-bsc-mpt-deposit-v1",
            rseed_input: format!("97:{}:{denom}", log.nonce).as_bytes(),
        },
    )?;
    let fast_filler = g.fast_bridge.resolve_canonical_settlement(
        bsc_cid,
        log.nonce,
        denom,
        amount_micro,
        log.recipient_sha256,
        cur_height,
    );
    g.bsc_lc.claimed_deposit_nonces.insert(log.nonce);
    g.bsc_lc.total_verified_deposits = g.bsc_lc.total_verified_deposits.saturating_add(1);
    let _ = g.evm_qmdb.put(
        qmdb_key,
        format!("{denom}:{amount_micro}:{recipient}").into_bytes(),
    );
    let qmdb_root = g
        .evm_qmdb
        .commit()
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "evm_qmdb commit failed after committed deposit mint");
            g.evm_qmdb.root()
        });
    if fast_filler.is_some() {
        let _ = g.fast_bridge.save(&g.fast_bridge_path);
    }

    let current_epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let (bounty_uum, bounty_pq_position, bounty_note_hex, bounty_prove_ms, bounty_verify_ms) =
        if !st.is_replicated_p2p
            && !relayer_addr.is_empty()
            && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
        {
            let prev_balance = g.bsc_lc.policy.community_pool_balance_uum;
            let prev_epoch_spent = g.bsc_lc.epoch_spent_uum;
            let prev_total_paid = g.bsc_lc.total_paid_uum;
            let bounty = g.bsc_lc.award_packet_bounty(current_epoch);
            if bounty > 0 {
                let mut ph_in = Vec::with_capacity(48);
                ph_in.extend_from_slice(&req.block_number.to_le_bytes());
                ph_in.extend_from_slice(&log.nonce.to_le_bytes());
                ph_in.extend_from_slice(&verified_header.receipts_root);
                let proof_hash = blake3_hash(b"penumbra2-bsc-mpt-deposit-proof-v1", &ph_in);
                match commit_relayer_reward_tx(
                    &mut g,
                    relayer_addr,
                    penumbra_consensus_simplex::bsc_light_client::BSC_TESTNET_CHAIN_ID,
                    log.nonce | (1u64 << 62),
                    proof_hash,
                    bounty,
                    b"penumbra2-bsc-pkt-bounty-v1",
                    format!("{}:{relayer_addr}", log.nonce).as_bytes(),
                    st.mainnet_mode,
                ) {
                    Ok((pos, note_hex, prove_ms, verify_ms)) => {
                        (bounty, pos, note_hex, prove_ms, verify_ms)
                    }
                    Err(err) => {
                        g.bsc_lc.policy.community_pool_balance_uum = prev_balance;
                        g.bsc_lc.epoch_spent_uum = prev_epoch_spent;
                        g.bsc_lc.total_paid_uum = prev_total_paid;
                        tracing::warn!(error = ?err, "non-fatal BSC deposit relayer bounty failed; keeping committed deposit mint");
                        (0, None, None, 0, 0)
                    }
                }
            } else {
                (0, None, None, 0, 0)
            }
        } else {
            (0, None, None, 0, 0)
        };

    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.bsc_lc
        .save(&g.bsc_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    push_tape(
        &mut g,
        "bridge",
        denom,
        "bsc-mpt",
        format!(
            "Proven BSC deposit #{}: {} {denom} (block #{})",
            log.nonce,
            amount_micro as f64 / 1_000_000.0,
            req.block_number
        ),
        None,
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "nonce": log.nonce,
        "block_number": req.block_number,
        "asset": denom,
        "amount_micro": amount_micro,
        "recipient_pq_addr": recipient,
        "pq_position": pq_position,
        "pq_note_hex": pq_note_hex,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "bounty_uum": bounty_uum,
        "bounty_pq_position": bounty_pq_position,
        "bounty_note_hex": bounty_note_hex,
        "bounty_prove_ms": bounty_prove_ms,
        "bounty_verify_ms": bounty_verify_ms,
        "fast_fill_settled_to": fast_filler,
        "verified_by": "bsc-parlia-bep126-bls12381+keccak-mpt+relayer-reward-r1cs",
    })))
}

// =============================================================================
// Tempo Commonware Simplex BLS12-381 MinSig Light Client (`/bridge/tempo/*`)
// =============================================================================

#[derive(Debug, serde::Deserialize)]
struct TempoRegisterClaimRequest {
    recipient_pq_addr: String,
}

#[derive(Debug, serde::Deserialize)]
struct TempoHeaderRequest {
    certificate_hex: String,
    header_rlp_hex: String,
}

#[derive(Debug, serde::Deserialize)]
struct TempoVaultDepositDto {
    chain_id: u64,
    token_hex: String,
    sender_hex: String,
    amount_raw: String,
    #[serde(default = "default_tempo_decimals")]
    token_decimals: u8,
    recipient_sha256_hex: String,
    nonce: u64,
}

fn default_tempo_decimals() -> u8 {
    6
}

#[derive(Debug, serde::Deserialize)]
struct TempoProveDepositRequest {
    block_number: u64,
    /// Optional TIP-20 `TransferWithMemo` receipt MPT mode fields:
    /// NOTE: `token_decimals` is NEVER accepted from the caller — decimals come strictly from
    /// `evm_bridge::curated_evm_tokens()` (uncurated tokens must use `PenumbraV2BridgeVaultV2`).
    #[serde(default)]
    tx_index: Option<u64>,
    #[serde(default)]
    log_index: Option<usize>,
    #[serde(default)]
    receipt_proof_hex: Vec<String>,
    #[serde(default)]
    token_address: Option<String>,
    /// Optional `PenumbraV2BridgeVaultV2` EIP-1186 storage proof mode fields:
    #[serde(default)]
    account_proof_hex: Vec<String>,
    #[serde(default)]
    storage_proof_hex: Vec<String>,
    #[serde(default)]
    deposit: Option<TempoVaultDepositDto>,
    /// Optional fast-bridge nonce (used when settling a TIP-20 deposit matched to a fast intent).
    #[serde(default)]
    nonce: Option<u64>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
}

async fn handle_tempo_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let lc = &g.tempo_lc;
    let tip20_custody = format!(
        "0x{}",
        hex::encode(penumbra_consensus_simplex::tempo_light_client::tempo_tip20_direct_custody_address())
    );
    Ok(Json(serde_json::json!({
        "chain_id": lc.chain_id,
        "network_identity_hex": lc.network_identity_hex,
        "from_epoch": lc.from_epoch,
        "latest_epoch": lc.latest_epoch,
        "latest_view": lc.latest_view,
        "finalized_block_number": lc.finalized_block_number,
        "cached_headers": lc.verified_headers.len(),
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "tip20_direct_custody_evm": tip20_custody,
        "verification": "commonware-simplex-bls12381-minsig+keccak-mpt",
    })))
}

async fn handle_tempo_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<TempoRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for tempo claim registration".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let digest_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.tempo_lc.recipient_hints)?;
    g.tempo_lc
        .save(&g.tempo_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "chain_id": penumbra_consensus_simplex::CHAIN_ID_TEMPO_MODERATO,
        "recipient_sha256_hex": digest_hex,
    })))
}

async fn handle_tempo_header(
    State(st): State<PqHttpState>,
    Json(req): Json<TempoHeaderRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for tempo header submission".to_string(),
        ));
    }
    let cert_bytes = decode_hex_bytes(&req.certificate_hex)?;
    let header_rlp = decode_hex_bytes(&req.header_rlp_hex)?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hdr = g
        .tempo_lc
        .verify_and_store_header(&cert_bytes, &header_rlp)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Tempo finality proof rejected: {e}")))?;
    g.tempo_lc
        .save(&g.tempo_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    push_tape(
        &mut g,
        "bridge",
        "pathUSD",
        "tempo-bls",
        format!(
            "Finalized Tempo #{} (epoch={} view={}) via Commonware BLS12-381 MinSig",
            hdr.block_number, hdr.epoch, hdr.view
        ),
        None,
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "chain_id": g.tempo_lc.chain_id,
        "block_number": hdr.block_number,
        "block_hash_hex": hex::encode(hdr.block_hash),
        "state_root_hex": hex::encode(hdr.state_root),
        "receipts_root_hex": hex::encode(hdr.receipts_root),
        "epoch": hdr.epoch,
        "view": hdr.view,
        "verified_by": "commonware-simplex-bls12381-minsig",
    })))
}

async fn handle_tempo_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<TempoProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let chain_id = penumbra_consensus_simplex::CHAIN_ID_TEMPO_MODERATO;
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(chain_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault_bytes = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let verified_header = g
        .tempo_lc
        .verified_headers
        .get(&req.block_number)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!(
                    "Tempo block #{} is not yet verified under Commonware BLS12-381 finality",
                    req.block_number
                ),
            )
        })?;

    let (replay_key, proof_id, fast_nonce, token_bytes, amount_raw, token_decimals, recip_sha256, mode_label) =
        if !req.receipt_proof_hex.is_empty() {
            let tx_index = req.tx_index.ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "tx_index required for TIP-20 TransferWithMemo receipt proof".to_string(),
                )
            })?;
            let token_hex = req
                .token_address
                .as_deref()
                .unwrap_or(penumbra_consensus_simplex::evm_bridge::TEMPO_PATH_USD_ADDR);
            let token = penumbra_consensus_simplex::parse_evm_address(token_hex)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            let token_lower = format!("0x{}", hex::encode(token));
            // Strictly look up canonical decimals from curated registry — NEVER trust caller input!
            let curated = penumbra_consensus_simplex::evm_bridge::curated_evm_tokens()
                .into_iter()
                .find(|t| t.chain_id == chain_id && t.address.eq_ignore_ascii_case(&token_lower))
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!(
                            "uncurated TIP-20 token {token_lower} must deposit via PenumbraV2BridgeVaultV2 EIP-1186 storage proof"
                        ),
                    )
                })?;
            let proof_nodes: Vec<Vec<u8>> = req
                .receipt_proof_hex
                .iter()
                .map(|h| decode_hex_bytes(h))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            // Use disjoint direct TIP-20 custody address (NEVER vault_bytes) to prevent double-minting.
            let custody_addr =
                penumbra_consensus_simplex::tempo_light_client::tempo_tip20_direct_custody_address();
            let xfer = penumbra_consensus_simplex::tempo_light_client::verify_tempo_tip20_transfer_receipt_proof(
                verified_header.receipts_root,
                tx_index,
                &proof_nodes,
                token,
                custody_addr,
                req.log_index,
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Tempo TIP-20 receipt proof failed: {e}")))?;
            (
                format!("tip20:{}:{tx_index}:{}", req.block_number, xfer.log_index),
                penumbra_consensus_simplex::interop_turnstile::InteropProofId::Tip20ReceiptLog {
                    block_number: req.block_number,
                    tx_index,
                    log_index: xfer.log_index,
                },
                // Never trust caller-supplied req.nonce in direct TIP-20 mode (prevents hijacking
                // unrelated fast_bridge vault fills).
                None,
                xfer.token,
                xfer.amount_raw,
                curated.decimals,
                xfer.memo,
                "tempo-commonware-bls12381+tip20-receipt-mpt",
            )
        } else if let Some(ref dep_dto) = req.deposit {
            if dep_dto.chain_id != chain_id {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("deposit.chain_id must be {chain_id}"),
                ));
            }
            let token = penumbra_consensus_simplex::parse_evm_address(&dep_dto.token_hex)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            let sender = penumbra_consensus_simplex::parse_evm_address(&dep_dto.sender_hex)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            let amount_raw: u128 = dep_dto
                .amount_raw
                .trim()
                .parse()
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid deposit.amount_raw".to_string()))?;
            let recip_sha256 = decode_hex_32(&dep_dto.recipient_sha256_hex)
                .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            let account_proof: Vec<Vec<u8>> = req
                .account_proof_hex
                .iter()
                .map(|h| decode_hex_bytes(h))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let storage_proof: Vec<Vec<u8>> = req
                .storage_proof_hex
                .iter()
                .map(|h| decode_hex_bytes(h))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let log = penumbra_consensus_simplex::eth_mpt::VerifiedShieldedDepositLog {
                chain_id: dep_dto.chain_id,
                token,
                sender,
                amount_raw,
                token_decimals: dep_dto.token_decimals,
                recipient_sha256: recip_sha256,
                nonce: dep_dto.nonce,
            };
            penumbra_consensus_simplex::eth_mpt::verify_deposit_storage_proof(
                verified_header.state_root,
                vault_bytes,
                penumbra_consensus_simplex::eth_mpt::VAULT_V2_DEPOSIT_COMMITMENTS_SLOT,
                &log,
                &account_proof,
                &storage_proof,
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Tempo EIP-1186 storage proof failed: {e}")))?;
            (
                format!("vault:{}", dep_dto.nonce),
                penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                    vault: vault_bytes,
                    nonce: dep_dto.nonce,
                },
                Some(dep_dto.nonce),
                token,
                amount_raw,
                dep_dto.token_decimals,
                recip_sha256,
                "tempo-commonware-bls12381+eip1186-storage-mpt",
            )
        } else {
            return Err((
                StatusCode::BAD_REQUEST,
                "provide either receipt_proof_hex (TIP-20) or account_proof_hex+storage_proof_hex+deposit (vault)".to_string(),
            ));
        };

    let recip_hex = hex::encode(recip_sha256);
    let recipient = match req
        .recipient_pq_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_string(),
        None => g
            .tempo_lc
            .recipient_hints
            .get(&recip_hex)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "recipient_pq_addr required (or pre-register via POST /bridge/tempo/register-claim)"
                        .to_string(),
                )
            })?,
    };

    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, recipient.as_bytes());
    let want_recip: [u8; 32] = hasher.finalize().into();
    if recip_sha256 != want_recip {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit recipient memo hash does not match recipient_pq_addr".to_string(),
        ));
    }

    let qmdb_key = format!("ibcv2/tempo-proof-deposits/{chain_id}/{replay_key}").into_bytes();
    if g.tempo_lc.claimed_deposits.contains(&replay_key) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((
            StatusCode::CONFLICT,
            format!("Tempo deposit '{replay_key}' already claimed"),
        ));
    }

    let path_usd_bytes =
        penumbra_consensus_simplex::parse_evm_address(penumbra_consensus_simplex::evm_bridge::TEMPO_PATH_USD_ADDR)
            .unwrap_or([0u8; 20]);
    let denom = if token_bytes == path_usd_bytes {
        "pathUSD".to_string()
    } else {
        penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(chain_id, token_bytes)
    };
    let amount_micro = penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(
        amount_raw,
        token_decimals,
    )
    .ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "deposit amount is 0 or overflows u64 micro units".to_string(),
        )
    })?;
    let denom_str = denom.as_str();

    // Validate recipient PQ address BEFORE mutating claimed_deposits / evm_qmdb / fast_bridge
    // so an invalid address can never permanently burn a proven deposit!
    if penumbra_pq_pool::PqAddress::from_penumbra2_string(recipient.trim()).is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid recipient_pq_addr: must be a valid penumbra2_ address".to_string(),
        ));
    }

    let cur_height = g.height;
    let pending_filler_addr = fast_nonce.and_then(|n| {
        let key = format!("{chain_id}:{n}");
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom_str
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == recip_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    });
    if let Some(ref filler_addr) = pending_filler_addr {
        if penumbra_pq_pool::PqAddress::from_penumbra2_string(filler_addr.trim()).is_none() {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid fast-bridge filler_pq_addr".to_string(),
            ));
        }
    }

    if let Some(n) = fast_nonce {
        if g.fast_bridge.is_in_flight(chain_id, n) {
            return Err((
                StatusCode::CONFLICT,
                "fast-bridge fill is currently in flight for this deposit".to_string(),
            ));
        }
    }
    let mint_to = pending_filler_addr.as_deref().unwrap_or(&recipient);
    let (pq_position, pq_note_hex, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id,
            proof_id,
            recipient: mint_to,
            denom: denom_str,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-tempo-mpt-deposit-v1",
            rseed_input: format!("{chain_id}:{replay_key}:{denom_str}").as_bytes(),
        },
    )?;
    let fast_filler = fast_nonce.and_then(|n| {
        g.fast_bridge.resolve_canonical_settlement(
            chain_id,
            n,
            denom_str,
            amount_micro,
            recip_sha256,
            cur_height,
        )
    });
    if fast_filler.is_some() {
        if let Err(e) = g.fast_bridge.save(&g.fast_bridge_path) {
            tracing::warn!(error = %e, "failed to persist fast_bridge after Tempo settlement");
        }
    }

    g.tempo_lc.claimed_deposits.insert(replay_key.clone());
    g.tempo_lc.total_verified_deposits = g.tempo_lc.total_verified_deposits.saturating_add(1);
    let _ = g.evm_qmdb.put(
        qmdb_key,
        format!("{denom_str}:{amount_micro}:{recipient}").into_bytes(),
    );
    let qmdb_root = g
        .evm_qmdb
        .commit()
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "evm_qmdb commit failed after committed deposit mint");
            g.evm_qmdb.root()
        });
    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.tempo_lc
        .save(&g.tempo_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    push_tape(
        &mut g,
        "bridge",
        denom_str,
        "tempo-bls",
        format!(
            "Proven Tempo deposit {replay_key}: {} {denom_str} (block #{})",
            amount_micro as f64 / 1_000_000.0,
            req.block_number
        ),
        None,
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "chain_id": chain_id,
        "replay_key": replay_key,
        "block_number": req.block_number,
        "asset": denom_str,
        "amount_micro": amount_micro,
        "recipient_pq_addr": recipient,
        "pq_position": pq_position,
        "pq_note_hex": pq_note_hex,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "fast_fill_settled_to": fast_filler,
        "verified_by": mode_label,
    })))
}

// =============================================================================
// Shared Helper for Light-Client Claim Hints & Deposit Finalization
// =============================================================================

fn resolve_claim_recipient(
    explicit: Option<&str>,
    recipient_sha256: [u8; 32],
    hints: &BTreeMap<String, String>,
    register_endpoint: &str,
) -> std::result::Result<String, (StatusCode, String)> {
    let recip_hex = hex::encode(recipient_sha256);
    let recipient = match explicit.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => hints.get(&recip_hex).cloned().ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("recipient_pq_addr required (or pre-register via POST {register_endpoint})"),
            )
        })?,
    };
    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, recipient.as_bytes());
    let want: [u8; 32] = hasher.finalize().into();
    if recipient_sha256 != want {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit recipientPqAddr hash does not match recipient_pq_addr".to_string(),
        ));
    }
    Ok(recipient)
}

fn register_hint_in_map(
    recipient_pq_addr: &str,
    hints: &mut BTreeMap<String, String>,
) -> std::result::Result<String, (StatusCode, String)> {
    let addr = recipient_pq_addr.trim();
    if penumbra_pq_pool::PqAddress::from_penumbra2_string(addr).is_none() {
        return Err((StatusCode::BAD_REQUEST, "invalid penumbra2_ address".to_string()));
    }
    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, addr.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    if hints.len() >= MAX_RECIPIENT_HINTS && !hints.contains_key(&hash_hex) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "recipient claim hint registry cap reached".to_string(),
        ));
    }
    hints.insert(hash_hex.clone(), addr.to_string());
    Ok(hash_hex)
}

fn decode_hex_vec(items: &[String]) -> std::result::Result<Vec<Vec<u8>>, (StatusCode, String)> {
    items.iter().map(|h| decode_hex_bytes(h)).collect()
}

fn decode_hex_32_http(s: &str) -> std::result::Result<[u8; 32], (StatusCode, String)> {
    let b = decode_hex_bytes(s)?;
    b.try_into()
        .map_err(|_| (StatusCode::BAD_REQUEST, "expected 32-byte hex value".to_string()))
}

// =============================================================================
// Base Sepolia (84532) OP Stack Fault-Proof Light Client (anchored to Sepolia L1)
// =============================================================================

#[derive(serde::Deserialize)]
struct BaseUpdateRequest {
    update: penumbra_consensus_simplex::l2_light_client::BaseL2Update,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct BaseProveDepositRequest {
    l2_block_number: u64,
    #[serde(default)]
    tx_index: Option<u64>,
    #[serde(default)]
    receipt_proof_hex: Vec<String>,
    #[serde(default)]
    deposit: Option<penumbra_consensus_simplex::eth_mpt::VerifiedShieldedDepositLog>,
    #[serde(default)]
    account_proof_hex: Vec<String>,
    #[serde(default)]
    storage_proof_hex: Vec<String>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

async fn handle_base_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let lc = &g.base_lc;
    let tip = lc
        .verified_headers
        .get(&lc.finalized_block_number)
        .map(|h| {
            serde_json::json!({
                "l2_block_number": h.l2_block_number,
                "l2_block_hash": format!("0x{}", hex::encode(h.l2_block_hash)),
                "l2_state_root": format!("0x{}", hex::encode(h.l2_state_root)),
                "output_root": format!("0x{}", hex::encode(h.output_root)),
                "l1_block_number": h.l1_block_number,
            })
        });
    Ok(Json(serde_json::json!({
        "bootstrapped": g.eth_lc.client.is_some(),
        "chain_id": penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_CHAIN_ID,
        "finalized_l2_block": lc.finalized_block_number,
        "tip": tip,
        "verified_headers_count": lc.verified_headers.len(),
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "policy": lc.policy,
        "last_paid_block": lc.last_paid_block,
        "epoch_spent_uum": lc.epoch_spent_uum,
        "total_paid_uum": lc.total_paid_uum,
    })))
}

async fn handle_base_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<EthRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for register-claim".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hash_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.base_lc.recipient_hints)?;
    g.base_lc
        .save(&g.base_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "recipient_sha256": format!("0x{hash_hex}"),
    })))
}

async fn handle_base_update(
    State(st): State<PqHttpState>,
    Json(req): Json<BaseUpdateRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded".to_string(),
        ));
    }
    if st.mainnet_mode
        && matches!(
            req.update.source,
            penumbra_consensus_simplex::l2_light_client::BaseAnchorSource::DisputeGameFactory { .. }
        )
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "mainnet Base updates require AnchorStateRegistry anchor source".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let l1_hdr = g
        .eth_lc
        .client
        .as_ref()
        .ok_or_else(|| {
            (
                StatusCode::PRECONDITION_REQUIRED,
                "Sepolia L1 light client not bootstrapped".to_string(),
            )
        })?
        .verified_execution_headers
        .get(&req.update.l1_block_number)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("Sepolia L1 block #{} not yet verified", req.update.l1_block_number),
            )
        })?;
    let verified = penumbra_consensus_simplex::l2_light_client::verify_base_l2_update_with_l1_timestamp(
        l1_hdr.state_root,
        l1_hdr.timestamp,
        penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_DGF_FINALITY_DELAY_SECS,
        &req.update,
        penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_ANCHOR_STATE_REGISTRY,
        penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_DISPUTE_GAME_FACTORY,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Base L2 proof rejected: {e}")))?;
    let l2_num = verified.l2_block_number;
    let out_root = verified.output_root;
    g.base_lc.record_header(verified);

    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let (bounty_uum, bounty_pos, bounty_note, prove_ms, verify_ms) = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.base_lc.policy.community_pool_balance_uum,
            g.base_lc.epoch_spent_uum,
            g.base_lc.total_paid_uum,
            g.base_lc.last_paid_block,
        );
        let bounty = g.base_lc.maybe_pay_header_bounty(epoch, l2_num);
        if bounty > 0 {
            let ph = blake3_hash(b"penumbra2-base-l2-hdr-v1", &out_root);
            match commit_relayer_reward_tx(
                &mut g,
                relayer_addr,
                penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_CHAIN_ID,
                l2_num,
                ph,
                bounty,
                b"penumbra2-base-hdr-bounty-v1",
                format!("{l2_num}:{relayer_addr}").as_bytes(),
                st.mainnet_mode,
            ) {
                Ok((p, n, pm, vm)) => (bounty, p, n, pm, vm),
                Err(err) => {
                    g.base_lc.policy.community_pool_balance_uum = prev.0;
                    g.base_lc.epoch_spent_uum = prev.1;
                    g.base_lc.total_paid_uum = prev.2;
                    g.base_lc.last_paid_block = prev.3;
                    tracing::warn!(error = ?err, "non-fatal Base L2 header relayer bounty failed; keeping recorded header");
                    (0, None, None, 0, 0)
                }
            }
        } else {
            (0, None, None, 0, 0)
        }
    } else {
        (0, None, None, 0, 0)
    };
    if bounty_uum > 0 {
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
    }
    g.base_lc
        .save(&g.base_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "l2_block_number": l2_num,
        "output_root": format!("0x{}", hex::encode(out_root)),
        "bounty_uum": bounty_uum,
        "bounty_pq_position": bounty_pos,
        "bounty_note_hex": bounty_note,
        "bounty_prove_ms": prove_ms,
        "bounty_verify_ms": verify_ms,
        "verified_by": "sepolia-l1-beacon+opstack-eip1186+relayer-reward-r1cs",
    })))
}

async fn handle_base_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<BaseProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let cid = penumbra_consensus_simplex::l2_light_client::BASE_SEPOLIA_CHAIN_ID;
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(cid)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hdr = g
        .base_lc
        .verified_headers
        .get(&req.l2_block_number)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("Base L2 block #{} not yet verified", req.l2_block_number),
            )
        })?;
    let log = if let Some(dep) = req.deposit {
        let acct_p = decode_hex_vec(&req.account_proof_hex)?;
        let stor_p = decode_hex_vec(&req.storage_proof_hex)?;
        if dep.chain_id != cid {
            return Err((StatusCode::BAD_REQUEST, "chain_id mismatch".to_string()));
        }
        penumbra_consensus_simplex::eth_mpt::verify_deposit_storage_proof(
            hdr.l2_state_root,
            vault,
            penumbra_consensus_simplex::eth_mpt::VAULT_V2_DEPOSIT_COMMITMENTS_SLOT,
            &dep,
            &acct_p,
            &stor_p,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Base EIP-1186 proof failed: {e}")))?;
        dep
    } else {
        let tx_idx = req.tx_index.ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "provide either deposit+account_proof_hex+storage_proof_hex or tx_index+receipt_proof_hex".to_string(),
            )
        })?;
        let r_p = decode_hex_vec(&req.receipt_proof_hex)?;
        penumbra_consensus_simplex::eth_mpt::verify_receipt_deposit_proof(
            hdr.l2_receipts_root,
            tx_idx,
            &r_p,
            vault,
            cid,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Base MPT receipt proof failed: {e}")))?
    };

    let recipient = resolve_claim_recipient(
        req.recipient_pq_addr.as_deref(),
        log.recipient_sha256,
        &g.base_lc.recipient_hints,
        "/bridge/base/register-claim",
    )?;
    let qmdb_key = format!("ibcv2/base-proof-deposits/{cid}/{}", log.nonce).into_bytes();
    if g.base_lc.claimed_deposit_nonces.contains(&log.nonce) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((StatusCode::CONFLICT, format!("Base deposit nonce {} already claimed", log.nonce)));
    }
    let denom = penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(cid, log.token);
    let amount_micro =
        penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(log.amount_raw, log.token_decimals)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid deposit amount".to_string()))?;
    let cur_height = g.height;
    let fast_filler = {
        let key = format!("{cid}:{}", log.nonce);
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == log.recipient_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    };
    if g.fast_bridge.is_in_flight(cid, log.nonce) {
        return Err((
            StatusCode::CONFLICT,
            "fast-bridge fill is currently in flight for this deposit".to_string(),
        ));
    }
    let mint_to = fast_filler.as_deref().unwrap_or(&recipient);
    let (pq_pos, pq_note, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id: cid,
            proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                vault,
                nonce: log.nonce,
            },
            recipient: mint_to,
            denom: &denom,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-base-l2-deposit-v1",
            rseed_input: format!("{cid}:{}:{denom}", log.nonce).as_bytes(),
        },
    )?;
    let fast_filler = g.fast_bridge.resolve_canonical_settlement(
        cid,
        log.nonce,
        &denom,
        amount_micro,
        log.recipient_sha256,
        cur_height,
    );
    g.base_lc.claimed_deposit_nonces.insert(log.nonce);
    g.base_lc.total_verified_deposits = g.base_lc.total_verified_deposits.saturating_add(1);
    let qmdb_root = g
        .evm_qmdb
        .commit_batch(&[penumbra_consensus_simplex::QmdbOp::Put {
            key: qmdb_key,
            value: format!("{denom}:{amount_micro}:{recipient}").into_bytes(),
        }])
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("evm_qmdb commit_batch failed: {e}"),
            )
        })?;
    if fast_filler.is_some() {
        let _ = g.fast_bridge.save(&g.fast_bridge_path);
    }
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.base_lc.policy.community_pool_balance_uum,
            g.base_lc.epoch_spent_uum,
            g.base_lc.total_paid_uum,
        );
        let b = g.base_lc.maybe_pay_packet_bounty(epoch);
        if b > 0 {
            let ph = blake3_hash(b"penumbra2-base-pkt-v1", &format!("{}:{}:{}", req.l2_block_number, log.nonce, hex::encode(hdr.output_root)).into_bytes());
            if let Err(err) = commit_relayer_reward_tx(&mut g, relayer_addr, cid, log.nonce | (1u64 << 62), ph, b, b"penumbra2-base-pkt-bounty-v1", format!("{}:{relayer_addr}", log.nonce).as_bytes(), st.mainnet_mode) {
                g.base_lc.policy.community_pool_balance_uum = prev.0;
                g.base_lc.epoch_spent_uum = prev.1;
                g.base_lc.total_paid_uum = prev.2;
                tracing::warn!(error = ?err, "non-fatal Base deposit relayer bounty failed; keeping committed deposit mint");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.base_lc.save(&g.base_lc_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "nonce": log.nonce,
        "asset": denom,
        "amount_micro": amount_micro,
        "pq_position": pq_pos,
        "pq_note_hex": pq_note,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "bounty_uum": bounty_uum,
        "fast_fill_settled_to": fast_filler,
    })))
}

// =============================================================================
// Arbitrum Sepolia (421614) BoLD Light Client (anchored to Sepolia L1)
// =============================================================================

#[derive(serde::Deserialize)]
struct ArbUpdateRequest {
    l1_block_number: u64,
    #[serde(default)]
    l1_anchor_block_number: Option<u64>,
    #[serde(default)]
    l1_ancestor_headers_rlp_hex: Vec<String>,
    l1_tx_index: u64,
    l1_receipt_proof_hex: Vec<String>,
    l2_header_rlp_hex: String,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct ArbProveDepositRequest {
    l2_block_number: u64,
    // Outbox Merkle proof mode (preferred — zero archive RPC needed!)
    #[serde(default)]
    outbox_l2_block: Option<u64>,
    #[serde(default)]
    outbox_leaf_index: Option<u64>,
    #[serde(default)]
    outbox_proof_hex: Vec<String>,
    #[serde(default)]
    outbox_l1_block: Option<u64>,
    #[serde(default)]
    outbox_l2_timestamp: Option<u64>,
    #[serde(default)]
    outbox_payload_hex: Option<String>,
    // Fallback receipt/storage proof mode
    #[serde(default)]
    tx_index: Option<u64>,
    #[serde(default)]
    receipt_proof_hex: Vec<String>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

async fn handle_arb_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let lc = &g.arb_lc;
    let tip = lc.verified_headers.get(&lc.finalized_block_number).map(|h| {
        serde_json::json!({
            "l2_block_number": h.l2_block_number,
            "l2_block_hash": format!("0x{}", hex::encode(h.l2_block_hash)),
            "send_root": format!("0x{}", hex::encode(h.send_root)),
            "assertion_hash": format!("0x{}", hex::encode(h.assertion_hash)),
            "l1_block_number": h.l1_block_number,
        })
    });
    Ok(Json(serde_json::json!({
        "bootstrapped": g.eth_lc.client.is_some(),
        "chain_id": penumbra_consensus_simplex::l2_light_client::ARB_SEPOLIA_CHAIN_ID,
        "finalized_l2_block": lc.finalized_block_number,
        "tip": tip,
        "verified_headers_count": lc.verified_headers.len(),
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "policy": lc.policy,
        "last_paid_block": lc.last_paid_block,
        "epoch_spent_uum": lc.epoch_spent_uum,
        "total_paid_uum": lc.total_paid_uum,
    })))
}

async fn handle_arb_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<EthRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for register-claim".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hash_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.arb_lc.recipient_hints)?;
    g.arb_lc
        .save(&g.arb_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "recipient_sha256": format!("0x{hash_hex}"),
    })))
}

async fn handle_arb_update(
    State(st): State<PqHttpState>,
    Json(req): Json<ArbUpdateRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded".to_string(),
        ));
    }
    let l1_ancestors = decode_hex_vec(&req.l1_ancestor_headers_rlp_hex)?;
    let l1_proof = decode_hex_vec(&req.l1_receipt_proof_hex)?;
    let l2_hdr_rlp = decode_hex_bytes(&req.l2_header_rlp_hex)?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let l1_hdr = {
        let client = g.eth_lc.client.as_mut().ok_or_else(|| {
            (
                StatusCode::PRECONDITION_REQUIRED,
                "Sepolia L1 light client not bootstrapped".to_string(),
            )
        })?;
        if !l1_ancestors.is_empty() {
            let anchor_block = req.l1_anchor_block_number.unwrap_or_else(|| {
                client
                    .latest_execution_block()
                    .map(|h| h.block_number)
                    .unwrap_or(0)
            });
            client
                .register_execution_ancestors_from_block(anchor_block, &l1_ancestors)
                .map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("invalid Sepolia L1 ancestor chain: {e}"),
                    )
                })?;
        }
        client
            .verified_execution_headers
            .get(&req.l1_block_number)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Sepolia L1 block #{} not yet verified", req.l1_block_number),
                )
            })?
    };
    let (assertion_hash, l2_block_hash, send_root) =
        penumbra_consensus_simplex::l2_light_client::verify_arb_assertion_confirmed_receipt(
            l1_hdr.receipts_root,
            req.l1_tx_index,
            &l1_proof,
            penumbra_consensus_simplex::l2_light_client::ARB_SEPOLIA_ROLLUP_CORE,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Arb AssertionConfirmed proof failed: {e}")))?;
    let l2_hdr = penumbra_consensus_simplex::eth_mpt::verify_and_decode_execution_header(
        &l2_hdr_rlp,
        l2_block_hash,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Arb L2 header RLP mismatch: {e}")))?;
    let l2_num = l2_hdr.block_number;
    g.arb_lc.record_header(
        penumbra_consensus_simplex::l2_light_client::VerifiedArbHeader {
            l2_block_number: l2_num,
            l2_block_hash,
            l2_state_root: l2_hdr.state_root,
            l2_receipts_root: l2_hdr.receipts_root,
            send_root,
            assertion_hash,
            l1_block_number: req.l1_block_number,
        },
    );
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.arb_lc.policy.community_pool_balance_uum,
            g.arb_lc.epoch_spent_uum,
            g.arb_lc.total_paid_uum,
            g.arb_lc.last_paid_block,
        );
        let b = g.arb_lc.maybe_pay_header_bounty(epoch, l2_num);
        if b > 0 {
            let ph = blake3_hash(b"penumbra2-arb-l2-hdr-v1", &assertion_hash);
            if let Err(err) = commit_relayer_reward_tx(
                &mut g,
                relayer_addr,
                penumbra_consensus_simplex::l2_light_client::ARB_SEPOLIA_CHAIN_ID,
                l2_num,
                ph,
                b,
                b"penumbra2-arb-hdr-bounty-v1",
                format!("{l2_num}:{relayer_addr}").as_bytes(),
                st.mainnet_mode,
            ) {
                g.arb_lc.policy.community_pool_balance_uum = prev.0;
                g.arb_lc.epoch_spent_uum = prev.1;
                g.arb_lc.total_paid_uum = prev.2;
                g.arb_lc.last_paid_block = prev.3;
                tracing::warn!(error = ?err, "non-fatal Arbitrum L2 header relayer bounty failed; keeping recorded header");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if bounty_uum > 0 {
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
    }
    g.arb_lc
        .save(&g.arb_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "l2_block_number": l2_num,
        "assertion_hash": format!("0x{}", hex::encode(assertion_hash)),
        "send_root": format!("0x{}", hex::encode(send_root)),
        "bounty_uum": bounty_uum,
        "verified_by": "sepolia-l1-beacon+arb-bold+relayer-reward-r1cs",
    })))
}

async fn handle_arb_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<ArbProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let cid = penumbra_consensus_simplex::l2_light_client::ARB_SEPOLIA_CHAIN_ID;
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(cid)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hdr = g
        .arb_lc
        .verified_headers
        .get(&req.l2_block_number)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("Arb L2 block #{} not yet verified", req.l2_block_number),
            )
        })?;
    let log = if let (Some(leaf_idx), Some(payload_hex)) = (req.outbox_leaf_index, req.outbox_payload_hex.as_deref()) {
        let payload = decode_hex_bytes(payload_hex)?;
        let siblings: Vec<[u8; 32]> = req
            .outbox_proof_hex
            .iter()
            .map(|h| decode_hex_32_http(h))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let l1_blk = req.outbox_l1_block.unwrap_or(0);
        let l2_ts = req.outbox_l2_timestamp.unwrap_or(0);
        let leaf_l2_blk = req.outbox_l2_block.unwrap_or(req.l2_block_number);
        if leaf_l2_blk > req.l2_block_number {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "outbox_l2_block ({leaf_l2_blk}) exceeds verified l2_block_number ({})",
                    req.l2_block_number
                ),
            ));
        }
        let leaf = penumbra_consensus_simplex::l2_light_client::arb_outbox_leaf_hash(
            vault,
            vault,
            leaf_l2_blk,
            l1_blk,
            l2_ts,
            0,
            &payload,
        );
        penumbra_consensus_simplex::l2_light_client::verify_arb_outbox_merkle_proof(
            hdr.send_root,
            leaf_idx,
            leaf,
            &siblings,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Arb Outbox Merkle proof failed: {e}")))?;
        penumbra_consensus_simplex::l2_light_client::decode_vault_v2_deposit_payload(&payload, cid)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Arb Outbox payload invalid: {e}")))?
    } else {
        let tx_idx = req.tx_index.ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "provide outbox_leaf_index+outbox_payload_hex+outbox_proof_hex or tx_index+receipt_proof_hex".to_string(),
            )
        })?;
        let r_p = decode_hex_vec(&req.receipt_proof_hex)?;
        penumbra_consensus_simplex::eth_mpt::verify_receipt_deposit_proof(
            hdr.l2_receipts_root,
            tx_idx,
            &r_p,
            vault,
            cid,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Arb receipt MPT proof failed: {e}")))?
    };

    let recipient = resolve_claim_recipient(
        req.recipient_pq_addr.as_deref(),
        log.recipient_sha256,
        &g.arb_lc.recipient_hints,
        "/bridge/arb/register-claim",
    )?;
    let qmdb_key = format!("ibcv2/arb-proof-deposits/{cid}/{}", log.nonce).into_bytes();
    if g.arb_lc.claimed_deposit_nonces.contains(&log.nonce) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((StatusCode::CONFLICT, format!("Arb deposit nonce {} already claimed", log.nonce)));
    }
    let denom = penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(cid, log.token);
    let amount_micro =
        penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(log.amount_raw, log.token_decimals)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid deposit amount".to_string()))?;
    let cur_height = g.height;
    let fast_filler = {
        let key = format!("{cid}:{}", log.nonce);
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == log.recipient_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    };
    if g.fast_bridge.is_in_flight(cid, log.nonce) {
        return Err((
            StatusCode::CONFLICT,
            "fast-bridge fill is currently in flight for this deposit".to_string(),
        ));
    }
    let mint_to = fast_filler.as_deref().unwrap_or(&recipient);
    let (pq_pos, pq_note, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id: cid,
            proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                vault,
                nonce: log.nonce,
            },
            recipient: mint_to,
            denom: &denom,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-arb-l2-deposit-v1",
            rseed_input: format!("{cid}:{}:{denom}", log.nonce).as_bytes(),
        },
    )?;
    let fast_filler = g.fast_bridge.resolve_canonical_settlement(
        cid,
        log.nonce,
        &denom,
        amount_micro,
        log.recipient_sha256,
        cur_height,
    );
    g.arb_lc.claimed_deposit_nonces.insert(log.nonce);
    g.arb_lc.total_verified_deposits = g.arb_lc.total_verified_deposits.saturating_add(1);
    let qmdb_root = g
        .evm_qmdb
        .commit_batch(&[penumbra_consensus_simplex::QmdbOp::Put {
            key: qmdb_key,
            value: format!("{denom}:{amount_micro}:{recipient}").into_bytes(),
        }])
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("evm_qmdb commit_batch failed: {e}"),
            )
        })?;
    if fast_filler.is_some() {
        let _ = g.fast_bridge.save(&g.fast_bridge_path);
    }
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.arb_lc.policy.community_pool_balance_uum,
            g.arb_lc.epoch_spent_uum,
            g.arb_lc.total_paid_uum,
        );
        let b = g.arb_lc.maybe_pay_packet_bounty(epoch);
        if b > 0 {
            let ph = blake3_hash(b"penumbra2-arb-pkt-v1", &format!("{}:{}:{}", req.l2_block_number, log.nonce, hex::encode(hdr.send_root)).into_bytes());
            if let Err(err) = commit_relayer_reward_tx(&mut g, relayer_addr, cid, log.nonce | (1u64 << 62), ph, b, b"penumbra2-arb-pkt-bounty-v1", format!("{}:{relayer_addr}", log.nonce).as_bytes(), st.mainnet_mode) {
                g.arb_lc.policy.community_pool_balance_uum = prev.0;
                g.arb_lc.epoch_spent_uum = prev.1;
                g.arb_lc.total_paid_uum = prev.2;
                tracing::warn!(error = ?err, "non-fatal Arbitrum deposit relayer bounty failed; keeping committed deposit mint");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.arb_lc.save(&g.arb_lc_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "nonce": log.nonce,
        "asset": denom,
        "amount_micro": amount_micro,
        "pq_position": pq_pos,
        "pq_note_hex": pq_note,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "bounty_uum": bounty_uum,
        "fast_fill_settled_to": fast_filler,
    })))
}

// =============================================================================
// Injective EVM Testnet (1439 / injective-888) CometBFT Ed25519 + ICS-23 IAVL
// =============================================================================

#[derive(serde::Deserialize)]
struct InjHeaderSubmitRequest {
    signed_header: serde_json::Value,
    validators: serde_json::Value,
    #[serde(default)]
    next_validators: Option<serde_json::Value>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct InjProveDepositRequest {
    proof_height: u64,
    deposit: penumbra_consensus_simplex::eth_mpt::VerifiedShieldedDepositLog,
    proof_ops: Vec<penumbra_consensus_simplex::cometbft_light_client::ProofOpJson>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

async fn handle_inj_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let lc = &g.inj_lc;
    Ok(Json(serde_json::json!({
        "bootstrapped": lc.bootstrapped,
        "chain_id": lc.evm_chain_id,
        "cosmos_chain_id": lc.chain_id_str,
        "trusted_height": lc.trusted_height,
        "cached_app_hashes": lc.app_hashes.len(),
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "policy": lc.policy,
        "last_paid_height": lc.last_paid_height,
        "epoch_spent_uum": lc.epoch_spent_uum,
        "total_paid_uum": lc.total_paid_uum,
    })))
}

async fn handle_inj_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<EthRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for register-claim".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hash_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.inj_lc.recipient_hints)?;
    g.inj_lc
        .save(&g.inj_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "recipient_sha256": format!("0x{hash_hex}"),
    })))
}

async fn handle_inj_bootstrap(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<InjHeaderSubmitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if g.inj_lc.bootstrapped {
        return Err((StatusCode::CONFLICT, "Injective light client already bootstrapped".to_string()));
    }
    let sh_json = req.signed_header.to_string();
    let vals_json = req.validators.to_string();
    let next_vals_json = req.next_validators.as_ref().map(|v| v.to_string());
    let h = g
        .inj_lc
        .bootstrap_from_json(&sh_json, &vals_json, next_vals_json.as_deref())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Injective bootstrap rejected: {e}")))?;
    g.inj_lc
        .save(&g.inj_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "trusted_height": h,
        "chain_id": penumbra_consensus_simplex::cometbft_light_client::INJECTIVE_EVM_CHAIN_ID,
    })))
}

async fn handle_inj_update(
    State(st): State<PqHttpState>,
    Json(req): Json<InjHeaderSubmitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let next_vals_json = req.next_validators.as_ref().map(|v| v.to_string());
    let h = g
        .inj_lc
        .apply_update_from_json(
            &req.signed_header.to_string(),
            &req.validators.to_string(),
            next_vals_json.as_deref(),
            now_secs,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Injective update rejected: {e}")))?;
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.inj_lc.policy.community_pool_balance_uum,
            g.inj_lc.epoch_spent_uum,
            g.inj_lc.total_paid_uum,
            g.inj_lc.last_paid_height,
        );
        let b = g.inj_lc.maybe_pay_header_bounty(epoch, h);
        if b > 0 {
            let ah = g.inj_lc.get_app_hash(h).unwrap_or([0u8; 32]);
            let ph = blake3_hash(b"penumbra2-inj-hdr-v1", &ah);
            if let Err(err) = commit_relayer_reward_tx(
                &mut g,
                relayer_addr,
                penumbra_consensus_simplex::cometbft_light_client::INJECTIVE_EVM_CHAIN_ID,
                h,
                ph,
                b,
                b"penumbra2-inj-hdr-bounty-v1",
                format!("{h}:{relayer_addr}").as_bytes(),
                st.mainnet_mode,
            ) {
                g.inj_lc.policy.community_pool_balance_uum = prev.0;
                g.inj_lc.epoch_spent_uum = prev.1;
                g.inj_lc.total_paid_uum = prev.2;
                g.inj_lc.last_paid_height = prev.3;
                tracing::warn!(error = ?err, "non-fatal Injective header relayer bounty failed; keeping recorded header");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if bounty_uum > 0 {
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
    }
    g.inj_lc
        .save(&g.inj_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "trusted_height": h,
        "bounty_uum": bounty_uum,
        "verified_by": "injective-cometbft-ed25519+relayer-reward-r1cs",
    })))
}

async fn handle_inj_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<InjProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let cid = penumbra_consensus_simplex::cometbft_light_client::INJECTIVE_EVM_CHAIN_ID;
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(cid)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let app_hash_next = g
        .inj_lc
        .get_app_hash(req.proof_height.saturating_add(1))
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("missing verified Injective app_hash at height {} (proof_height + 1)", req.proof_height + 1),
            )
        })?;
    let commit = penumbra_consensus_simplex::cometbft_light_client::verify_injective_deposit_ics23(
        app_hash_next,
        vault,
        &req.deposit,
        &req.proof_ops,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Injective ICS-23 proof failed: {e}")))?;
    let recipient = resolve_claim_recipient(
        req.recipient_pq_addr.as_deref(),
        req.deposit.recipient_sha256,
        &g.inj_lc.recipient_hints,
        "/bridge/inj/register-claim",
    )?;
    let qmdb_key = format!("ibcv2/inj-proof-deposits/{cid}/{}", req.deposit.nonce).into_bytes();
    if g.inj_lc.claimed_deposit_nonces.contains(&req.deposit.nonce) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((StatusCode::CONFLICT, format!("Injective deposit nonce {} already claimed", req.deposit.nonce)));
    }
    let denom = penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(cid, req.deposit.token);
    let amount_micro = penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(
        req.deposit.amount_raw,
        req.deposit.token_decimals,
    )
    .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid deposit amount".to_string()))?;
    let cur_height = g.height;
    let fast_filler = {
        let key = format!("{cid}:{}", req.deposit.nonce);
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == req.deposit.recipient_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    };
    if g.fast_bridge.is_in_flight(cid, req.deposit.nonce) {
        return Err((
            StatusCode::CONFLICT,
            "fast-bridge fill is currently in flight for this deposit".to_string(),
        ));
    }
    let mint_to = fast_filler.as_deref().unwrap_or(&recipient);
    let (pq_pos, pq_note, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id: cid,
            proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                vault,
                nonce: req.deposit.nonce,
            },
            recipient: mint_to,
            denom: &denom,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-inj-ics23-deposit-v1",
            rseed_input: format!("{cid}:{}:{denom}", req.deposit.nonce).as_bytes(),
        },
    )?;
    let fast_filler = g.fast_bridge.resolve_canonical_settlement(
        cid,
        req.deposit.nonce,
        &denom,
        amount_micro,
        req.deposit.recipient_sha256,
        cur_height,
    );
    g.inj_lc.claimed_deposit_nonces.insert(req.deposit.nonce);
    g.inj_lc.total_verified_deposits = g.inj_lc.total_verified_deposits.saturating_add(1);
    let qmdb_root = g
        .evm_qmdb
        .commit_batch(&[penumbra_consensus_simplex::QmdbOp::Put {
            key: qmdb_key,
            value: format!("{denom}:{amount_micro}:{recipient}").into_bytes(),
        }])
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("evm_qmdb commit_batch failed: {e}"),
            )
        })?;
    if fast_filler.is_some() {
        let _ = g.fast_bridge.save(&g.fast_bridge_path);
    }
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.inj_lc.policy.community_pool_balance_uum,
            g.inj_lc.epoch_spent_uum,
            g.inj_lc.total_paid_uum,
        );
        let b = g.inj_lc.maybe_pay_packet_bounty(epoch);
        if b > 0 {
            let ph = blake3_hash(b"penumbra2-inj-pkt-v1", &commit);
            if let Err(err) = commit_relayer_reward_tx(&mut g, relayer_addr, cid, req.deposit.nonce | (1u64 << 62), ph, b, b"penumbra2-inj-pkt-bounty-v1", format!("{}:{relayer_addr}", req.deposit.nonce).as_bytes(), st.mainnet_mode) {
                g.inj_lc.policy.community_pool_balance_uum = prev.0;
                g.inj_lc.epoch_spent_uum = prev.1;
                g.inj_lc.total_paid_uum = prev.2;
                tracing::warn!(error = ?err, "non-fatal Injective deposit relayer bounty failed; keeping committed deposit mint");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.inj_lc.save(&g.inj_lc_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "nonce": req.deposit.nonce,
        "asset": denom,
        "amount_micro": amount_micro,
        "pq_position": pq_pos,
        "pq_note_hex": pq_note,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "bounty_uum": bounty_uum,
        "fast_fill_settled_to": fast_filler,
    })))
}

// =============================================================================
// Polkadot Hub Paseo (420420417) GRANDPA Ed25519 + Blake2-256 Trie Light Client
// =============================================================================

#[derive(serde::Deserialize)]
struct DotBootstrapRequest {
    set_id: u64,
    authorities_scale_hex: String,
    relay_header_scale_hex: String,
    justification_scale_hex: String,
    paras_heads_proof_hex: Vec<String>,
}

#[derive(serde::Deserialize)]
struct DotUpdateRequest {
    relay_header_scale_hex: String,
    justification_scale_hex: String,
    paras_heads_proof_hex: Vec<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

#[derive(serde::Deserialize)]
struct DotProveDepositRequest {
    ah_block_number: u64,
    deposit: penumbra_consensus_simplex::eth_mpt::VerifiedShieldedDepositLog,
    account_info_proof_hex: Vec<String>,
    child_root_proof_hex: Vec<String>,
    child_slot_proof_hex: Vec<String>,
    #[serde(default)]
    recipient_pq_addr: Option<String>,
    #[serde(default)]
    relayer_pq_addr: Option<String>,
}

async fn handle_dot_light_client_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let lc = &g.dot_lc;
    let tip = lc.verified_ah_headers.get(&lc.finalized_ah_block).map(|h| {
        serde_json::json!({
            "ah_block_number": h.ah_block_number,
            "ah_block_hash": format!("0x{}", hex::encode(h.ah_block_hash)),
            "ah_state_root": format!("0x{}", hex::encode(h.ah_state_root)),
            "relay_block_number": h.relay_block_number,
        })
    });
    Ok(Json(serde_json::json!({
        "bootstrapped": lc.bootstrapped,
        "chain_id": lc.evm_chain_id,
        "set_id": lc.set_id,
        "authority_count": lc.authorities.len(),
        "finalized_relay_block": lc.finalized_relay_block,
        "finalized_ah_block": lc.finalized_ah_block,
        "tip": tip,
        "total_verified_headers": lc.total_verified_headers,
        "total_verified_deposits": lc.total_verified_deposits,
        "policy": lc.policy,
        "last_paid_block": lc.last_paid_block,
        "epoch_spent_uum": lc.epoch_spent_uum,
        "total_paid_uum": lc.total_paid_uum,
    })))
}

async fn handle_dot_register_claim(
    State(st): State<PqHttpState>,
    Json(req): Json<EthRegisterClaimRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for register-claim".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let hash_hex = register_hint_in_map(&req.recipient_pq_addr, &mut g.dot_lc.recipient_hints)?;
    g.dot_lc
        .save(&g.dot_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "recipient_sha256": format!("0x{hash_hex}"),
    })))
}

async fn handle_dot_bootstrap(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DotBootstrapRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let auths_bytes = decode_hex_bytes(&req.authorities_scale_hex)?;
    let hdr_bytes = decode_hex_bytes(&req.relay_header_scale_hex)?;
    let just_bytes = decode_hex_bytes(&req.justification_scale_hex)?;
    let proof_nodes = decode_hex_vec(&req.paras_heads_proof_hex)?;
    let auths = penumbra_consensus_simplex::polkadot_light_client::decode_authority_list(&auths_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("authorities decode: {e}")))?;
    let relay_hdr = penumbra_consensus_simplex::polkadot_light_client::decode_substrate_header(&hdr_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("relay header decode: {e}")))?;
    let justification =
        penumbra_consensus_simplex::polkadot_light_client::decode_grandpa_justification(&just_bytes)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("justification decode: {e}")))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if g.dot_lc.bootstrapped {
        return Err((StatusCode::CONFLICT, "Polkadot light client already bootstrapped".to_string()));
    }
    let mut trial = g.dot_lc.clone();
    trial.set_authorities(req.set_id, &auths);
    let verified = trial
        .apply_verified_header(&relay_hdr, &justification, &proof_nodes, true)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("GRANDPA bootstrap rejected: {e}")))?;
    trial
        .save(&g.dot_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    g.dot_lc = trial;
    Ok(Json(serde_json::json!({
        "ok": true,
        "relay_block_number": verified.relay_block_number,
        "ah_block_number": verified.ah_block_number,
        "ah_state_root": format!("0x{}", hex::encode(verified.ah_state_root)),
    })))
}

async fn handle_dot_update(
    State(st): State<PqHttpState>,
    Json(req): Json<DotUpdateRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded".to_string(),
        ));
    }
    let hdr_bytes = decode_hex_bytes(&req.relay_header_scale_hex)?;
    let just_bytes = decode_hex_bytes(&req.justification_scale_hex)?;
    let proof_nodes = decode_hex_vec(&req.paras_heads_proof_hex)?;
    let relay_hdr = penumbra_consensus_simplex::polkadot_light_client::decode_substrate_header(&hdr_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("relay header decode: {e}")))?;
    let justification =
        penumbra_consensus_simplex::polkadot_light_client::decode_grandpa_justification(&just_bytes)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("justification decode: {e}")))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if !g.dot_lc.bootstrapped {
        return Err((StatusCode::PRECONDITION_REQUIRED, "Polkadot light client not bootstrapped".to_string()));
    }
    let verified = g
        .dot_lc
        .apply_verified_header(&relay_hdr, &justification, &proof_nodes, false)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("GRANDPA update rejected: {e}")))?;
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.dot_lc.policy.community_pool_balance_uum,
            g.dot_lc.epoch_spent_uum,
            g.dot_lc.total_paid_uum,
            g.dot_lc.last_paid_block,
        );
        let b = g.dot_lc.maybe_pay_header_bounty(epoch, verified.relay_block_number);
        if b > 0 {
            let ph = blake3_hash(b"penumbra2-dot-hdr-v1", &verified.ah_state_root);
            if let Err(err) = commit_relayer_reward_tx(
                &mut g,
                relayer_addr,
                penumbra_consensus_simplex::polkadot_light_client::POLKADOT_PASEO_EVM_CHAIN_ID,
                verified.relay_block_number,
                ph,
                b,
                b"penumbra2-dot-hdr-bounty-v1",
                format!("{}:{relayer_addr}", verified.relay_block_number).as_bytes(),
                st.mainnet_mode,
            ) {
                g.dot_lc.policy.community_pool_balance_uum = prev.0;
                g.dot_lc.epoch_spent_uum = prev.1;
                g.dot_lc.total_paid_uum = prev.2;
                g.dot_lc.last_paid_block = prev.3;
                tracing::warn!(error = ?err, "non-fatal Polkadot header relayer bounty failed; keeping recorded header");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if bounty_uum > 0 {
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
    }
    g.dot_lc
        .save(&g.dot_lc_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "relay_block_number": verified.relay_block_number,
        "ah_block_number": verified.ah_block_number,
        "ah_state_root": format!("0x{}", hex::encode(verified.ah_state_root)),
        "bounty_uum": bounty_uum,
        "verified_by": "paseo-grandpa-ed25519+blake2-trie+relayer-reward-r1cs",
    })))
}

async fn handle_dot_prove_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<DotProveDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP light-client minting is disabled in replicated P2P consensus mode; claims must enter via consensus".to_string(),
        ));
    }
    let cid = penumbra_consensus_simplex::polkadot_light_client::POLKADOT_PASEO_EVM_CHAIN_ID;
    let spec = penumbra_consensus_simplex::evm_testnet_by_id(cid)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let vault = penumbra_consensus_simplex::parse_evm_address(&spec.vault_contract)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let acct_p = decode_hex_vec(&req.account_info_proof_hex)?;
    let root_p = decode_hex_vec(&req.child_root_proof_hex)?;
    let slot_p = decode_hex_vec(&req.child_slot_proof_hex)?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ah_hdr = g
        .dot_lc
        .verified_ah_headers
        .get(&req.ah_block_number)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("Asset Hub Paseo block #{} not yet verified", req.ah_block_number),
            )
        })?;
    let commit = penumbra_consensus_simplex::polkadot_light_client::verify_paseo_deposit_trie_proof(
        ah_hdr.ah_state_root,
        vault,
        &req.deposit,
        &acct_p,
        &root_p,
        &slot_p,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Paseo 4-hop trie proof failed: {e}")))?;
    let recipient = resolve_claim_recipient(
        req.recipient_pq_addr.as_deref(),
        req.deposit.recipient_sha256,
        &g.dot_lc.recipient_hints,
        "/bridge/dot/register-claim",
    )?;
    let qmdb_key = format!("ibcv2/dot-proof-deposits/{cid}/{}", req.deposit.nonce).into_bytes();
    if g.dot_lc.claimed_deposit_nonces.contains(&req.deposit.nonce) || g.evm_qmdb.get(&qmdb_key).is_some() {
        return Err((StatusCode::CONFLICT, format!("Paseo deposit nonce {} already claimed", req.deposit.nonce)));
    }
    let denom = penumbra_consensus_simplex::evm_bridge::canonical_evm_asset_denom(cid, req.deposit.token);
    let amount_micro = penumbra_consensus_simplex::evm_bridge::scale_raw_amount_to_micro(
        req.deposit.amount_raw,
        req.deposit.token_decimals,
    )
    .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid deposit amount".to_string()))?;
    let cur_height = g.height;
    let fast_filler = {
        let key = format!("{cid}:{}", req.deposit.nonce);
        g.fast_bridge
            .fills
            .get(&key)
            .filter(|f| {
                !f.settled
                    && f.denom == denom
                    && f.gross_amount_micro == amount_micro
                    && f.recipient_sha256 == req.deposit.recipient_sha256
            })
            .map(|f| f.filler_pq_addr.clone())
    };
    if g.fast_bridge.is_in_flight(cid, req.deposit.nonce) {
        return Err((
            StatusCode::CONFLICT,
            "fast-bridge fill is currently in flight for this deposit".to_string(),
        ));
    }
    let mint_to = fast_filler.as_deref().unwrap_or(&recipient);
    let (pq_pos, pq_note, _) = mint_via_interop_turnstile(
        &mut g,
        InteropMintRequest {
            chain_id: cid,
            proof_id: penumbra_consensus_simplex::interop_turnstile::InteropProofId::VaultNonce {
                vault,
                nonce: req.deposit.nonce,
            },
            recipient: mint_to,
            denom: &denom,
            amount_base: amount_micro,
            rseed_domain: b"penumbra2-dot-trie-deposit-v1",
            rseed_input: format!("{cid}:{}:{denom}", req.deposit.nonce).as_bytes(),
        },
    )?;
    let fast_filler = g.fast_bridge.resolve_canonical_settlement(
        cid,
        req.deposit.nonce,
        &denom,
        amount_micro,
        req.deposit.recipient_sha256,
        cur_height,
    );
    g.dot_lc.claimed_deposit_nonces.insert(req.deposit.nonce);
    g.dot_lc.total_verified_deposits = g.dot_lc.total_verified_deposits.saturating_add(1);
    let qmdb_root = g
        .evm_qmdb
        .commit_batch(&[penumbra_consensus_simplex::QmdbOp::Put {
            key: qmdb_key,
            value: format!("{denom}:{amount_micro}:{recipient}").into_bytes(),
        }])
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("evm_qmdb commit_batch failed: {e}"),
            )
        })?;
    if fast_filler.is_some() {
        let _ = g.fast_bridge.save(&g.fast_bridge_path);
    }
    let epoch = g.pool.nullifiers.current_epoch;
    let relayer_addr = req.relayer_pq_addr.as_deref().map(str::trim).unwrap_or("");
    let bounty_uum = if !st.is_replicated_p2p
        && !relayer_addr.is_empty()
        && penumbra_pq_pool::PqAddress::from_penumbra2_string(relayer_addr).is_some()
    {
        let prev = (
            g.dot_lc.policy.community_pool_balance_uum,
            g.dot_lc.epoch_spent_uum,
            g.dot_lc.total_paid_uum,
        );
        let b = g.dot_lc.maybe_pay_packet_bounty(epoch);
        if b > 0 {
            let ph = blake3_hash(b"penumbra2-dot-pkt-v1", &commit);
            if let Err(err) = commit_relayer_reward_tx(&mut g, relayer_addr, cid, req.deposit.nonce | (1u64 << 62), ph, b, b"penumbra2-dot-pkt-bounty-v1", format!("{}:{relayer_addr}", req.deposit.nonce).as_bytes(), st.mainnet_mode) {
                g.dot_lc.policy.community_pool_balance_uum = prev.0;
                g.dot_lc.epoch_spent_uum = prev.1;
                g.dot_lc.total_paid_uum = prev.2;
                tracing::warn!(error = ?err, "non-fatal Polkadot deposit relayer bounty failed; keeping committed deposit mint");
                0
            } else {
                b
            }
        } else {
            0
        }
    } else {
        0
    };
    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
        persist_pq_pool_fsync(&g.pq_state_path, &bytes);
    }
    g.dot_lc.save(&g.dot_lc_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "nonce": req.deposit.nonce,
        "asset": denom,
        "amount_micro": amount_micro,
        "pq_position": pq_pos,
        "pq_note_hex": pq_note,
        "qmdb_root_hex": hex::encode(qmdb_root),
        "bounty_uum": bounty_uum,
        "fast_fill_settled_to": fast_filler,
    })))
}

// =============================================================================
// Trustless Permissionless Intent-Filler Fast Bridge (ZERO unbacked minting)
// =============================================================================

#[derive(serde::Deserialize)]
struct FastIntentsQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    chain_id: Option<u64>,
    #[serde(default)]
    tx_hash: Option<String>,
}

#[derive(serde::Deserialize)]
struct FastRegisterIntentRequest {
    chain_id: u64,
    nonce: u64,
    tx_hash: String,
    #[serde(default)]
    token_hex: String,
    denom: String,
    gross_amount_micro: u64,
    recipient_pq_addr: String,
    #[serde(default)]
    max_fee_bps: Option<u16>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(serde::Deserialize)]
struct FastFillRequest {
    chain_id: u64,
    nonce: u64,
    denom: String,
    gross_amount_micro: u64,
    net_amount_micro: u64,
    recipient_pq_addr: String,
    filler_pq_addr: String,
    tx_hex: String,
    #[serde(default)]
    encrypted_memos: Vec<String>,
    recipient_output_index: usize,
    recipient_note_hex: String,
}

fn is_deposit_canonically_claimed(g: &PqBridgeState, chain_id: u64, nonce: u64) -> bool {
    match chain_id {
        11155111 => g.eth_lc.claimed_deposit_nonces.contains(&nonce),
        97 => g.bsc_lc.claimed_deposit_nonces.contains(&nonce),
        42431 => g.tempo_lc.claimed_deposits.contains(&format!("vault:{nonce}")),
        84532 => g.base_lc.claimed_deposit_nonces.contains(&nonce),
        421614 => g.arb_lc.claimed_deposit_nonces.contains(&nonce),
        1439 => g.inj_lc.claimed_deposit_nonces.contains(&nonce),
        420420417 => g.dot_lc.claimed_deposit_nonces.contains(&nonce),
        _ => false,
    }
}

fn record_hint_for_chain(g: &mut PqBridgeState, chain_id: u64, recipient_pq_addr: &str) {
    let map = match chain_id {
        11155111 => &mut g.eth_lc.recipient_hints,
        97 => &mut g.bsc_lc.recipient_hints,
        42431 => &mut g.tempo_lc.recipient_hints,
        84532 => &mut g.base_lc.recipient_hints,
        421614 => &mut g.arb_lc.recipient_hints,
        1439 => &mut g.inj_lc.recipient_hints,
        420420417 => &mut g.dot_lc.recipient_hints,
        _ => return,
    };
    let _ = register_hint_in_map(recipient_pq_addr, map);
    match chain_id {
        11155111 => { let _ = g.eth_lc.save(&g.eth_lc_path); }
        97 => { let _ = g.bsc_lc.save(&g.bsc_lc_path); }
        42431 => { let _ = g.tempo_lc.save(&g.tempo_lc_path); }
        84532 => { let _ = g.base_lc.save(&g.base_lc_path); }
        421614 => { let _ = g.arb_lc.save(&g.arb_lc_path); }
        1439 => { let _ = g.inj_lc.save(&g.inj_lc_path); }
        420420417 => { let _ = g.dot_lc.save(&g.dot_lc_path); }
        _ => {}
    }
}

async fn handle_fast_bridge_info(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let now_unix = now_unix_ms() / 1000;
    let (open, filled, settled, expired) = g.fast_bridge.counts(now_unix);
    Ok(Json(serde_json::json!({
        "ok": true,
        "protocol_max_fee_bps": penumbra_consensus_simplex::fast_bridge::PROTOCOL_MAX_FAST_FEE_BPS,
        "default_fee_bps": penumbra_consensus_simplex::fast_bridge::DEFAULT_FAST_FEE_BPS,
        "default_ttl_secs": penumbra_consensus_simplex::fast_bridge::DEFAULT_INTENT_TTL_SECS,
        "open_intents": open,
        "filled_intents": filled,
        "settled_intents": settled,
        "expired_intents": expired,
        "total_fast_fills": g.fast_bridge.total_fast_fills,
        "total_settled_fills": g.fast_bridge.total_settled_fills,
        "total_fast_volume_micro": g.fast_bridge.total_fast_volume_micro.to_string(),
        "trust_model": "permissionless-intent-filler-backed-by-offline-lc",
    })))
}

#[derive(serde::Deserialize)]
struct ZcashBootstrapRequest {
    height: u32,
    header_hex: String,
    orchard_anchor_hex: String,
    min_confirmations: Option<u32>,
}

#[derive(serde::Deserialize)]
struct ZcashHeaderSubmitRequest {
    height: u32,
    header: crate::zcash_intent_light_client::ZcashBlockHeader,
    nu5_proof: crate::zcash_intent_light_client::Nu5OrchardAnchorProof,
}

#[derive(serde::Deserialize)]
struct ZcashFlyClientSubmitRequest {
    proof: crate::zcash_intent_light_client::FlyClientProof,
}

#[derive(serde::Deserialize)]
struct ZcashIntentRegisterRequest {
    #[serde(default)]
    pool: crate::zcash_intent_light_client::ZcashShieldedPool,
    direction: crate::zcash_intent_light_client::ZcashIntentDirection,
    maker_pq_addr: String,
    dest_orchard_ua: String,
    required_taz_zat: u64,
    escrow_asset: String,
    escrow_amount_micro: u64,
    expiry_zcash_height: u32,
}

#[derive(serde::Deserialize)]
struct ZcashIntentSettleRequest {
    intent_id: String,
    claimer_pq_addr: String,
    proof: crate::zcash_intent_light_client::OrchardPaymentProof,
}

#[derive(serde::Deserialize)]
struct ZcashIntentRefundRequest {
    intent_id: String,
}

async fn handle_zcash_intent_info(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let (open, settled, refunded) = g.counts();
    Ok(Json(serde_json::json!({
        "ok": true,
        "custody_mode": "zero_frost_intent_escrow",
        "network": g.network,
        "checkpoint_height": g.header_chain.checkpoint_height,
        "tip_height": g.header_chain.tip_height,
        "tip_block_hash_hex": hex::encode(g.header_chain.tip_block_hash),
        "tip_total_work_hex": hex::encode(g.header_chain.tip_total_work),
        "min_confirmations": g.header_chain.min_confirmations,
        "flyclient_enabled": true,
        "flyclient_samples": g.header_chain.flyclient_samples,
        "last_flyclient_root_hex": g.header_chain.last_flyclient_root.map(hex::encode),
        "verify_pow": g.header_chain.verify_pow,
        "open_intents": open,
        "settled_intents": settled,
        "refunded_intents": refunded,
        "consumed_cmxs": g.consumed_cmxs.len(),
    })))
}

async fn handle_zcash_intents_list(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let intents: Vec<_> = g.intents.values().cloned().collect();
    Ok(Json(serde_json::json!({
        "ok": true,
        "custody_mode": "zero_frost_intent_escrow",
        "intents": intents,
    })))
}

async fn handle_zcash_bootstrap(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ZcashBootstrapRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let raw_hdr = hex::decode(req.header_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid header_hex: {e}")))?;
    let hdr = crate::zcash_intent_light_client::ZcashBlockHeader::from_raw_bytes(&raw_hdr)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let anchor_vec = hex::decode(req.orchard_anchor_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid orchard_anchor_hex: {e}")))?;
    let anchor: [u8; 32] = anchor_vec
        .try_into()
        .map_err(|_| (StatusCode::BAD_REQUEST, "orchard_anchor_hex must be 32 bytes".to_string()))?;
    let mut g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let block_hash = g
        .header_chain
        .bootstrap_checkpoint(
            req.height,
            &hdr,
            anchor,
            req.min_confirmations,
            !st.mainnet_mode,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.save_atomic()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut display_hash = block_hash;
    display_hash.reverse();
    Ok(Json(serde_json::json!({
        "ok": true,
        "checkpoint_height": g.header_chain.checkpoint_height,
        "block_hash_hex": hex::encode(display_hash),
        "orchard_anchor_hex": hex::encode(anchor),
        "tip_total_work_hex": hex::encode(g.header_chain.tip_total_work),
        "min_confirmations": g.header_chain.min_confirmations,
    })))
}

async fn handle_zcash_header_submit(
    State(st): State<PqHttpState>,
    Json(req): Json<ZcashHeaderSubmitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if st.mainnet_mode {
        return Err((
            StatusCode::FORBIDDEN,
            "raw /bridge/zcash/headers is disabled on mainnet (use /bridge/zcash/flyclient)"
                .to_string(),
        ));
    }
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for zcash headers".to_string(),
        ));
    }
    let mut g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let block_hash = g
        .header_chain
        .submit_header(req.height, &req.header, &req.nu5_proof)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.save_atomic()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "height": req.height,
        "block_hash_hex": hex::encode(block_hash),
        "orchard_anchor_hex": hex::encode(req.nu5_proof.orchard_anchor),
        "tip_height": g.header_chain.tip_height,
    })))
}

async fn handle_zcash_flyclient_submit(
    State(st): State<PqHttpState>,
    Json(req): Json<ZcashFlyClientSubmitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.flyclient_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for flyclient proof submission".to_string(),
        ));
    }
    let mut g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let (tip_height, tip_block_hash, finalized_orchard_anchor) = g
        .header_chain
        .submit_flyclient_proof(&req.proof)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.save_atomic()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "tip_height": tip_height,
        "tip_block_hash_hex": hex::encode(tip_block_hash),
        "finalized_orchard_anchor_hex": hex::encode(finalized_orchard_anchor),
        "tip_total_work_hex": hex::encode(g.header_chain.tip_total_work),
    })))
}

async fn handle_zcash_intent_register(
    State(st): State<PqHttpState>,
    Json(req): Json<ZcashIntentRegisterRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for zcash intent registration".to_string(),
        ));
    }
    let mut g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let intent = g
        .register_intent(
            crate::zcash_intent_light_client::RegisterZcashIntentInput {
                pool: req.pool,
                direction: req.direction,
                maker_pq_addr: req.maker_pq_addr,
                dest_orchard_ua: req.dest_orchard_ua,
                required_taz_zat: req.required_taz_zat,
                escrow_asset: req.escrow_asset,
                escrow_amount_micro: req.escrow_amount_micro,
                expiry_zcash_height: req.expiry_zcash_height,
                created_at_ms: now_unix_ms(),
            },
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.save_atomic()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": intent,
    })))
}

async fn handle_zcash_intent_settle(
    State(st): State<PqHttpState>,
    Json(req): Json<ZcashIntentSettleRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for zcash intent settlement".to_string(),
        ));
    }
    let mut g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let intent = g
        .settle_intent(&req.intent_id, &req.claimer_pq_addr, &req.proof)
        .map_err(|e| match e {
            crate::zcash_intent_light_client::ZcashLightClientError::IntentNotFound(_) => {
                (StatusCode::NOT_FOUND, e.to_string())
            }
            crate::zcash_intent_light_client::ZcashLightClientError::IntentNotOpen(_)
            | crate::zcash_intent_light_client::ZcashLightClientError::CmxAlreadyConsumed => {
                (StatusCode::CONFLICT, e.to_string())
            }
            _ => (StatusCode::BAD_REQUEST, e.to_string()),
        })?;
    g.save_atomic()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": intent,
    })))
}

async fn handle_zcash_intent_refund(
    State(st): State<PqHttpState>,
    Json(req): Json<ZcashIntentRefundRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for zcash intent refund".to_string(),
        ));
    }
    let mut g = st
        .zcash_intents
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let intent = g
        .refund_expired_intent(&req.intent_id)
        .map_err(|e| match e {
            crate::zcash_intent_light_client::ZcashLightClientError::IntentNotFound(_) => {
                (StatusCode::NOT_FOUND, e.to_string())
            }
            crate::zcash_intent_light_client::ZcashLightClientError::IntentNotOpen(_)
            | crate::zcash_intent_light_client::ZcashLightClientError::RefundTooEarly { .. } => {
                (StatusCode::CONFLICT, e.to_string())
            }
            _ => (StatusCode::BAD_REQUEST, e.to_string()),
        })?;
    g.save_atomic()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": intent,
    })))
}

async fn handle_fast_bridge_intents(
    State(st): State<PqHttpState>,
    axum::extract::Query(q): axum::extract::Query<FastIntentsQuery>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let status_filter = match q.status.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("all") => None,
        Some("open") => Some(penumbra_consensus_simplex::fast_bridge::IntentStatus::Open),
        Some("filled") => Some(penumbra_consensus_simplex::fast_bridge::IntentStatus::Filled),
        Some("settled") => Some(penumbra_consensus_simplex::fast_bridge::IntentStatus::Settled),
        Some("expired") => Some(penumbra_consensus_simplex::fast_bridge::IntentStatus::Expired),
        Some(other) => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unknown status filter: {other}"),
            ))
        }
    };
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let now_unix = now_unix_ms() / 1000;
    let intents = g.fast_bridge.list_intents(
        status_filter,
        q.chain_id,
        q.tx_hash.as_deref(),
        now_unix,
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "intents": intents,
    })))
}

async fn handle_fast_bridge_register_intent(
    State(st): State<PqHttpState>,
    Json(req): Json<FastRegisterIntentRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for fast-bridge intent registration".to_string(),
        ));
    }
    if penumbra_pq_pool::PqAddress::from_penumbra2_string(req.recipient_pq_addr.trim()).is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid recipient_pq_addr".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if is_deposit_canonically_claimed(&g, req.chain_id, req.nonce) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "deposit {}:{} is already canonically proven and claimed",
                req.chain_id, req.nonce
            ),
        ));
    }
    let now_unix = now_unix_ms() / 1000;
    let intent = g
        .fast_bridge
        .register_intent(penumbra_consensus_simplex::fast_bridge::RegisterIntentInput {
            chain_id: req.chain_id,
            nonce: req.nonce,
            tx_hash: req.tx_hash,
            token_hex: req.token_hex,
            denom: req.denom,
            gross_amount_micro: req.gross_amount_micro,
            recipient_pq_addr: req.recipient_pq_addr.clone(),
            max_fee_bps: req
                .max_fee_bps
                .unwrap_or(penumbra_consensus_simplex::fast_bridge::DEFAULT_FAST_FEE_BPS),
            ttl_secs: req.ttl_secs,
            now_unix,
        })
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    record_hint_for_chain(&mut g, req.chain_id, &req.recipient_pq_addr);
    g.fast_bridge
        .save(&g.fast_bridge_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": intent,
    })))
}

async fn handle_fast_bridge_fill(
    State(st): State<PqHttpState>,
    Json(req): Json<FastFillRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "direct HTTP fast-bridge fill is disabled in replicated P2P consensus mode; fills must enter via consensus".to_string(),
        ));
    }
    if !st.submit_tx_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for fast-bridge fill".to_string(),
        ));
    }
    let Some(recipient_addr) =
        penumbra_pq_pool::PqAddress::from_penumbra2_string(req.recipient_pq_addr.trim())
    else {
        return Err((StatusCode::BAD_REQUEST, "invalid recipient_pq_addr".to_string()));
    };
    if penumbra_pq_pool::PqAddress::from_penumbra2_string(req.filler_pq_addr.trim()).is_none() {
        return Err((StatusCode::BAD_REQUEST, "invalid filler_pq_addr".to_string()));
    }
    let tx_bytes = hex::decode(req.tx_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid tx_hex: {e}")))?;
    if tx_bytes.len() > 512 * 1024 {
        return Err((StatusCode::BAD_REQUEST, "PQ transaction exceeds 512 KB cap".to_string()));
    }
    let pq_tx: PqTransaction = postcard::from_bytes(&tx_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode PqTransaction: {e:?}")))?;
    let note_bytes = hex::decode(req.recipient_note_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid recipient_note_hex: {e}")))?;
    let recipient_note: penumbra_pq_pool::PqNote = postcard::from_bytes(&note_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode recipient note: {e:?}")))?;

    // Verify recipient note cryptographically matches the claimed output in the tx BEFORE reserving.
    if recipient_note.address != recipient_addr {
        return Err((
            StatusCode::BAD_REQUEST,
            "recipient_note.address does not match recipient_pq_addr".to_string(),
        ));
    }
    let expected_asset = asset_id_from_denom(req.denom.trim());
    if recipient_note.asset_id != expected_asset {
        return Err((
            StatusCode::BAD_REQUEST,
            "recipient_note.asset_id does not match denom".to_string(),
        ));
    }
    if recipient_note.amount != req.net_amount_micro {
        return Err((
            StatusCode::BAD_REQUEST,
            "recipient_note.amount does not match net_amount_micro".to_string(),
        ));
    }
    let note_cm = recipient_note.commitment();
    if pq_tx.body.output_commitments.get(req.recipient_output_index) != Some(&note_cm) {
        return Err((
            StatusCode::BAD_REQUEST,
            "output_commitments[recipient_output_index] does not match recipient_note commitment"
                .to_string(),
        ));
    }
    let effect_hash_hex = hex::encode(pq_tx.body.effect_hash());

    // Atomically validate intent and acquire in-flight reservation, guarded by an RAII
    // drop guard so client disconnects or early errors during pre-verification always release.
    struct FastBridgeReservationGuard {
        bridge: Arc<Mutex<PqBridgeState>>,
        chain_id: u64,
        nonce: u64,
        armed: bool,
    }
    impl FastBridgeReservationGuard {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }
    impl Drop for FastBridgeReservationGuard {
        fn drop(&mut self) {
            if self.armed {
                if let Ok(mut g) = self.bridge.lock() {
                    g.fast_bridge.release_reservation(self.chain_id, self.nonce);
                }
            }
        }
    }

    let (_snap_anchors, _snap_min_profile) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        if is_deposit_canonically_claimed(&g, req.chain_id, req.nonce) {
            return Err((
                StatusCode::CONFLICT,
                format!(
                    "deposit {}:{} is already canonically proven and claimed",
                    req.chain_id, req.nonce
                ),
            ));
        }
        let now_unix = now_unix_ms() / 1000;
        g.fast_bridge
            .validate_and_reserve_fill(&penumbra_consensus_simplex::fast_bridge::ReserveFillInput {
                chain_id: req.chain_id,
                nonce: req.nonce,
                denom: req.denom.clone(),
                gross_amount_micro: req.gross_amount_micro,
                net_amount_micro: req.net_amount_micro,
                recipient_pq_addr: req.recipient_pq_addr.clone(),
                now_unix,
            })
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
        (g.pool.valid_anchors.clone(), g.pool.min_security_profile)
    };
    let mut reservation_guard = FastBridgeReservationGuard {
        bridge: st.bridge.clone(),
        chain_id: req.chain_id,
        nonce: req.nonce,
        armed: true,
    };

    // Pre-verify Ligerito HVZK proof off the lock.
    let preverify_key = blake3_hash(b"penumbra2-pq-preverify", &tx_bytes);
    let tx_bytes_check = tx_bytes.clone();
    let tx = postcard::from_bytes::<PqTransaction>(&tx_bytes_check).map_err(|e| {
        (StatusCode::BAD_REQUEST, format!("decode PqTransaction: {e:?}"))
    })?;
    crate::rpc_security::check_public_submit_tx_flows(&tx)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    for flow in &tx.body.external_flows {
        if let penumbra_pq_pool::ExternalValueFlow::IbcV2EvmBurn {
            evm_chain_id,
            token_contract,
            asset_id,
            ..
        } = flow
        {
            validate_ibcv2_evm_burn_flow(*evm_chain_id, *token_contract, *asset_id)
                .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        }
    }
    let (anchor_ok, nf_spent, snap_min_profile) = match st.bridge.lock() {
        Ok(g) => (
            g.pool.valid_anchors.contains(&tx.body.anchor_root),
            tx.body
                .nullifiers
                .iter()
                .any(|nf| g.pool.spent_canonical_nullifiers.contains(nf)),
            g.pool.min_security_profile,
        ),
        Err(_) => (false, false, penumbra_pq_pool::SecurityProfile::Qrom128),
    };
    if !anchor_ok {
        return Err((StatusCode::BAD_REQUEST, "unknown or expired anchor".to_string()));
    }
    if nf_spent {
        return Err((StatusCode::BAD_REQUEST, "nullifier already spent".to_string()));
    }
    let single_anchor: std::collections::BTreeSet<[u8; 32]> =
        std::iter::once(tx.body.anchor_root).collect();
    let verify_res = tokio::task::spawn_blocking(move || {
        let metrics = penumbra_pq_pool::verify_tx_independent_with_min_profile(
            &tx,
            &single_anchor,
            snap_min_profile,
            |_| false,
        )
        .map_err(|e| e.to_string())?;
        Ok::<_, String>((tx, metrics))
    })
    .await;
    match verify_res {
        Ok(Ok((tx, metrics))) => {
            if let Ok(mut cache) = st.preverify_cache.lock() {
                cache.insert(
                    preverify_key,
                    PreverifiedEntry {
                        tx,
                        metrics,
                        verified_min_profile: snap_min_profile,
                    },
                );
            }
        }
        Ok(Err(e)) => {
            return Err((StatusCode::BAD_REQUEST, format!("fill proof rejected: {e}")));
        }
        Err(e) => {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("preverify join error: {e}")));
        }
    }

    validate_encrypted_memos(&req.encrypted_memos)?;
    let (reply_tx, reply_rx) = oneshot::channel();
    if st
        .pq_submit
        .send(PendingPqTx {
            tx_bytes,
            encrypted_memos: req.encrypted_memos,
            swap_recipient: None,
            reply: reply_tx,
        })
        .is_err()
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "simplex block driver stopped".to_string(),
        ));
    }

    // Disarm the pre-submit guard and transfer ownership of the reservation to an unconditional
    // detached committer task that waits strictly for the block driver's reply (or drop) — never
    // releasing prematurely on client disconnect or an arbitrary wall-clock timeout.
    reservation_guard.disarm();
    let (http_tx, http_rx) =
        oneshot::channel::<std::result::Result<serde_json::Value, (StatusCode, String)>>();
    let st_bg = st.clone();
    let req_chain_id = req.chain_id;
    let req_nonce = req.nonce;
    let req_denom = req.denom.clone();
    let req_gross = req.gross_amount_micro;
    let req_net = req.net_amount_micro;
    let req_recip = req.recipient_pq_addr.clone();
    let req_filler = req.filler_pq_addr.clone();
    let req_out_idx = req.recipient_output_index;
    let effect_hash_bg = effect_hash_hex.clone();
    tokio::spawn(async move {
        let outcome = match reply_rx.await {
            Ok(r) if r.ok => {
                let fill_output_position = r.first_output_pos.saturating_add(req_out_idx as u64);
                match st_bg.bridge.lock() {
                    Ok(mut g) => match g.fast_bridge.commit_fill(
                        penumbra_consensus_simplex::fast_bridge::CommitFillInput {
                            chain_id: req_chain_id,
                            nonce: req_nonce,
                            denom: req_denom.clone(),
                            gross_amount_micro: req_gross,
                            net_amount_micro: req_net,
                            recipient_pq_addr: req_recip,
                            filler_pq_addr: req_filler,
                            fill_height: r.height,
                            fill_output_position,
                            fill_tx_effect_hash_hex: effect_hash_bg,
                            now_unix: now_unix_ms() / 1000,
                        },
                    ) {
                        Ok(assignment) => {
                            let save_err = g
                                .fast_bridge
                                .save(&g.fast_bridge_path)
                                .err()
                                .map(|e| e.to_string());
                            if let Some(ref e) = save_err {
                                tracing::error!(
                                    chain_id = req_chain_id,
                                    nonce = req_nonce,
                                    error = %e,
                                    "failed to persist fast_bridge after commit_fill"
                                );
                            }
                            push_tape(
                                &mut g,
                                "bridge",
                                &req_denom,
                                "fast-fill",
                                format!(
                                    "Fast-filled {}:{} ({:.6} {} at block #{})",
                                    req_chain_id,
                                    req_nonce,
                                    req_net as f64 / 1_000_000.0,
                                    req_denom,
                                    r.height
                                ),
                                None,
                            );
                            if let Some(e) = save_err {
                                Err((StatusCode::INTERNAL_SERVER_ERROR, e))
                            } else {
                                Ok(serde_json::json!({
                                    "ok": true,
                                    "fill": assignment,
                                    "block_height": r.height,
                                    "block_ms": r.block_ms,
                                }))
                            }
                        }
                        Err(e) => {
                            tracing::error!(
                                chain_id = req_chain_id,
                                nonce = req_nonce,
                                error = %e,
                                "fast_bridge commit_fill failed after block finality"
                            );
                            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
                        }
                    },
                    Err(_) => Err((StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string())),
                }
            }
            Ok(r) => {
                if let Ok(mut g) = st_bg.bridge.lock() {
                    g.fast_bridge.release_reservation(req_chain_id, req_nonce);
                }
                Err((
                    StatusCode::BAD_REQUEST,
                    r.error.unwrap_or_else(|| "fill tx rejected".to_string()),
                ))
            }
            Err(_) => {
                if let Ok(mut g) = st_bg.bridge.lock() {
                    g.fast_bridge.release_reservation(req_chain_id, req_nonce);
                }
                Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "simplex block driver dropped fill reply channel".to_string(),
                ))
            }
        };
        let _ = http_tx.send(outcome);
    });

    match tokio::time::timeout(Duration::from_secs(20), http_rx).await {
        Ok(Ok(Ok(json))) => Ok(Json(json)),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(_)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "fill committer task aborted".to_string(),
        )),
        Err(_) => Err((
            StatusCode::ACCEPTED,
            "fill tx still pending Simplex finality; in-flight reservation held until finalized or rejected"
                .to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Shielded DEX Intents & Competing JIT Solver Settlement (`/dex/intents/*`)
// ---------------------------------------------------------------------------

fn load_or_create_dex_intent_escrow_seed(path: &std::path::Path) -> Result<[u8; 32], anyhow::Error> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .with_context(|| format!("stat {}", path.display()))?
                .permissions()
                .mode();
            if (mode & 0o077) != 0 {
                anyhow::bail!(
                    "dex_intent_escrow.key {} has insecure permissions {:04o}; expected 0600",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }
    match std::fs::read(path) {
        Ok(raw_bytes) => {
            let bytes = zeroize::Zeroizing::new(raw_bytes);
            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok(arr);
            }
            anyhow::bail!("corrupt dex_intent_escrow.key at {}", path.display());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("read dex_intent_escrow.key at {}", path.display()));
        }
    }
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    atomic_write_fsync_mode(path, &seed, true).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(seed)
}

fn dex_intent_escrow_key(seed: &[u8; 32]) -> PqSpendKey {
    PqSpendKey::from_seed(*seed)
}

#[derive(serde::Deserialize)]
struct DexIntentSubmitRequest {
    maker_pq_addr: String,
    input_denom: String,
    output_denom: String,
    input_amount: u64,
    min_output_amount: u64,
    #[serde(default)]
    ttl_blocks: Option<u64>,
    nonce_hex: String,
    escrow_note_hex: String,
    escrow_output_index: usize,
    escrow_tx_hex: String,
    #[serde(default)]
    encrypted_memos: Vec<String>,
    #[serde(default)]
    cancel_auth_hash_hex: Option<String>,
    #[serde(default)]
    maker_memo_ek_hex: Option<String>,
}

#[derive(serde::Deserialize)]
struct DexIntentFillRequest {
    intent_id: String,
    solver_pq_addr: String,
    #[serde(default)]
    solver_label: String,
    fill_output_amount: u64,
    maker_output_note_hex: String,
    maker_output_index: usize,
    fill_tx_hex: String,
    #[serde(default)]
    encrypted_memos: Vec<String>,
    #[serde(default)]
    solver_memo_ek_hex: Option<String>,
}

#[derive(serde::Deserialize)]
struct DexIntentCancelRequest {
    intent_id: String,
    caller_pq_addr: String,
    #[serde(default)]
    cancel_preimage_hex: Option<String>,
}

fn validate_encrypted_memos(memos: &[String]) -> Result<(), (StatusCode, String)> {
    if memos.len() > 64 {
        return Err((
            StatusCode::BAD_REQUEST,
            "encrypted_memos exceeds max count (64)".to_string(),
        ));
    }
    for m in memos {
        let trimmed = m.trim();
        if trimmed.len() > 8192 || (trimmed.len() % 2 != 0) || hex::decode(trimmed).is_err() {
            return Err((
                StatusCode::BAD_REQUEST,
                "encrypted_memos entry exceeds 8192 hex chars or is invalid hex".to_string(),
            ));
        }
    }
    Ok(())
}

async fn submit_preverified_pq_tx(
    st: &PqHttpState,
    tx_bytes: Vec<u8>,
    encrypted_memos: Vec<String>,
) -> std::result::Result<(PqSubmitTxResponse, String), (StatusCode, String)> {
    validate_encrypted_memos(&encrypted_memos)?;
    let preverify_key = blake3_hash(b"penumbra2-pq-preverify", &tx_bytes);
    let tx_peek = postcard::from_bytes::<PqTransaction>(&tx_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode PqTransaction: {e:?}")))?;
    let (anchor_ok, any_nf_spent, snap_min_profile) = match st.bridge.lock() {
        Ok(g) => (
            g.pool.valid_anchors.contains(&tx_peek.body.anchor_root),
            tx_peek
                .body
                .nullifiers
                .iter()
                .any(|nf| g.pool.spent_canonical_nullifiers.contains(nf)),
            g.pool.min_security_profile,
        ),
        Err(_) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "lock poisoned".to_string(),
            ))
        }
    };
    if !anchor_ok {
        return Err((
            StatusCode::BAD_REQUEST,
            "proof rejected: unknown anchor root".to_string(),
        ));
    }
    if any_nf_spent {
        return Err((
            StatusCode::BAD_REQUEST,
            "proof rejected: nullifier already spent".to_string(),
        ));
    }
    let anchor_root_check = tx_peek.body.anchor_root;
    let verify_res = tokio::task::spawn_blocking(move || {
        crate::rpc_security::check_public_submit_tx_flows(&tx_peek)?;
        let eff_hex = hex::encode(tx_peek.body.effect_hash());
        let mut allowed_anchors = std::collections::BTreeSet::new();
        allowed_anchors.insert(anchor_root_check);
        let metrics = penumbra_pq_pool::verify_tx_independent_with_min_profile(
            &tx_peek,
            &allowed_anchors,
            snap_min_profile,
            |_| false,
        )
        .map_err(|e| e.to_string())?;
        Ok::<_, String>((tx_peek, metrics, eff_hex))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("preverify join: {e}")))?
    .map_err(|e| (StatusCode::BAD_REQUEST, format!("proof rejected: {e}")))?;
    let (tx, metrics, eff_hex) = verify_res;
    if let Ok(mut cache) = st.preverify_cache.lock() {
        cache.insert(
            preverify_key,
            PreverifiedEntry {
                tx,
                metrics,
                verified_min_profile: snap_min_profile,
            },
        );
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    st.pq_submit
        .send(PendingPqTx {
            tx_bytes,
            encrypted_memos,
            swap_recipient: None,
            reply: reply_tx,
        })
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "simplex block driver stopped".to_string(),
            )
        })?;
    let resp = tokio::time::timeout(Duration::from_secs(20), reply_rx)
        .await
        .map_err(|_| {
            (
                StatusCode::GATEWAY_TIMEOUT,
                "timed out waiting for Simplex block finality".to_string(),
            )
        })?
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "simplex driver dropped reply".to_string(),
            )
        })?;
    if !resp.ok {
        return Err((
            StatusCode::BAD_REQUEST,
            resp.error.unwrap_or_else(|| "tx rejected by pool".to_string()),
        ));
    }
    Ok((resp, eff_hex))
}

async fn release_escrow_note_to(
    st: &PqHttpState,
    escrow_note_hex: &str,
    escrow_pos: u64,
    recipient_pq_addr: &str,
    rseed_tag: &[u8],
    recipient_denom: &str,
    recipient_ek_hex: Option<&str>,
) -> std::result::Result<(String, u64, String, u64), (StatusCode, String)> {
    let escrow_seed = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?
        .dex_intent_escrow_seed;
    release_keyed_escrow_note_to(
        st,
        dex_intent_escrow_key(&escrow_seed),
        escrow_seed,
        escrow_note_hex,
        escrow_pos,
        recipient_pq_addr,
        rseed_tag,
        recipient_denom,
        recipient_ek_hex,
    )
    .await
}

async fn release_keyed_escrow_note_to(
    st: &PqHttpState,
    escrow_sk: PqSpendKey,
    escrow_seed: [u8; 32],
    escrow_note_hex: &str,
    escrow_pos: u64,
    recipient_pq_addr: &str,
    rseed_tag: &[u8],
    recipient_denom: &str,
    recipient_ek_hex: Option<&str>,
) -> std::result::Result<(String, u64, String, u64), (StatusCode, String)> {
    let escrow_raw = hex::decode(escrow_note_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad escrow_note_hex: {e}")))?;
    let escrow_note: PqNote = postcard::from_bytes(&escrow_raw)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode escrow note: {e:?}")))?;
    let recipient_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(recipient_pq_addr.trim())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid recipient_pq_addr".to_string()))?;

    let (anchor, epoch, path, profile) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let anchor = g.pool.state_tree.root();
        let epoch = g.pool.nullifiers.current_epoch;
        let path = g.pool.state_tree.witness(escrow_pos).ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                format!("escrow note position {escrow_pos} not found in state tree"),
            )
        })?;
        (anchor, epoch, path, g.pool.min_security_profile)
    };
    // Secret-keyed PRF derived from the node's 0600 `dex_intent_escrow.key`:
    // unpredictable to third parties while remaining deterministic across retries.
    let mut prf_in = Vec::with_capacity(32 + rseed_tag.len());
    prf_in.extend_from_slice(&escrow_seed);
    prf_in.extend_from_slice(rseed_tag);
    let out_rseed = blake3_hash(b"penumbra2-dex-intent-release-rseed-v2", &prf_in);
    let out_note = PqNote::new(
        escrow_note.asset_id,
        escrow_note.amount,
        recipient_addr,
        out_rseed,
    );
    let out_note_for_memo = out_note.clone();
    let out_note_hex = hex::encode(
        postcard::to_allocvec(&out_note)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:?}")))?,
    );
    let plan = PqTransactionPlan {
        epoch,
        spends: vec![penumbra_pq_pool::SpendPlan {
            note: escrow_note,
            position: escrow_pos,
        }],
        outputs: vec![out_note],
        swaps: vec![],
        external_flows: vec![],
    };
    let tx_bytes = tokio::task::spawn_blocking(move || {
        let prover = PqTxProver::with_profile(profile);
        let fvk = escrow_sk.full_viewing_key();
        let (unsigned, r_auths, _) = prover
            .prove_tx_hot_unsigned(&plan, anchor, &[path], &[], &fvk)
            .map_err(|e| format!("hot prove escrow release: {e}"))?;
        let (tx, _, _) = prover
            .sign_spend_auth_cold(unsigned, &plan, &r_auths, &escrow_sk)
            .map_err(|e| format!("cold sign escrow release: {e}"))?;
        postcard::to_allocvec(&tx).map_err(|e| format!("encode release tx: {e:?}"))
    })
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("release join: {e}")))?
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let (resp, tx_hash) = submit_preverified_pq_tx(st, tx_bytes, Vec::new()).await?;
    if let Some(ek_hex) = recipient_ek_hex {
        if let Ok(mut g) = st.bridge.lock() {
            push_encrypted_note_memo_with_ek(
                &mut g,
                recipient_denom,
                &out_note_for_memo,
                resp.first_output_pos,
                Some(ek_hex),
            );
        }
        flush_encrypted_notes_off_lock(st);
    }
    Ok((out_note_hex, resp.first_output_pos, tx_hash, resp.height))
}

fn validate_optional_mlkem_ek_hex(
    ek: Option<&str>,
    field: &str,
) -> std::result::Result<Option<String>, (StatusCode, String)> {
    let Some(raw) = ek.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let bytes = hex::decode(raw)
        .map_err(|_| (StatusCode::BAD_REQUEST, format!("invalid {field}: not valid hex")))?;
    let arr: [u8; penumbra_pq_pool::MLKEM768_EK_BYTES] = bytes.try_into().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            format!(
                "invalid {field}: must be {} bytes ({} hex chars)",
                penumbra_pq_pool::MLKEM768_EK_BYTES,
                penumbra_pq_pool::MLKEM768_EK_BYTES * 2
            ),
        )
    })?;
    if !penumbra_pq_pool::PqKemEncryptedMemo::validate_mlkem768_ek(&arr) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("invalid {field}: failed ML-KEM-768 encapsulation key validation"),
        ));
    }
    Ok(Some(raw.to_ascii_lowercase()))
}

async fn handle_dex_intents_list(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<penumbra_consensus_simplex::intents::DexIntentSnapshot>, StatusCode> {
    let mut g = st.bridge.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let escrow_addr = dex_intent_escrow_key(&g.dex_intent_escrow_seed)
        .address(0)
        .to_penumbra2_string();
    let height = g.height;
    g.dex_intents.expire_stale(height);
    Ok(Json(g.dex_intents.snapshot(escrow_addr, height)))
}

async fn handle_dex_intent_submit(
    State(st): State<PqHttpState>,
    Json(mut req): Json<DexIntentSubmitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for dex intent submit".to_string(),
        ));
    }
    req.maker_memo_ek_hex =
        validate_optional_mlkem_ek_hex(req.maker_memo_ek_hex.as_deref(), "maker_memo_ek_hex")?;
    let _maker_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(req.maker_pq_addr.trim())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid maker_pq_addr".to_string()))?;
    let tx_bytes = hex::decode(req.escrow_tx_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid escrow_tx_hex: {e}")))?;
    if tx_bytes.len() > 512 * 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "PQ transaction exceeds 512 KB cap".to_string(),
        ));
    }
    let escrow_tx: PqTransaction = postcard::from_bytes(&tx_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode escrow_tx: {e:?}")))?;
    let note_raw = hex::decode(req.escrow_note_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid escrow_note_hex: {e}")))?;
    let escrow_note: PqNote = postcard::from_bytes(&note_raw)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode escrow_note: {e:?}")))?;

    let escrow_addr = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        dex_intent_escrow_key(&g.dex_intent_escrow_seed).address(0)
    };
    if escrow_note.address != escrow_addr {
        return Err((
            StatusCode::BAD_REQUEST,
            "escrow_note.address does not match DEX intent escrow address".to_string(),
        ));
    }
    let expected_in_asset = asset_id_from_denom(req.input_denom.trim());
    if escrow_note.asset_id != expected_in_asset || escrow_note.amount != req.input_amount {
        return Err((
            StatusCode::BAD_REQUEST,
            "escrow_note asset or amount does not match intent input".to_string(),
        ));
    }
    if escrow_tx.body.output_commitments.get(req.escrow_output_index)
        != Some(&escrow_note.commitment())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "escrow_tx output commitment does not match escrow_note".to_string(),
        ));
    }

    // Atomically reserve capacity and fixed (intent_id, expiry_height) BEFORE locking escrow on-chain.
    let (reserved_id, reserved_expiry_height) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let pre = penumbra_consensus_simplex::intents::RegisterDexIntentInput {
            maker_pq_addr: req.maker_pq_addr.clone(),
            input_denom: req.input_denom.clone(),
            output_denom: req.output_denom.clone(),
            input_amount: req.input_amount,
            min_output_amount: req.min_output_amount,
            current_height: g.height,
            ttl_blocks: req.ttl_blocks,
            nonce_hex: req.nonce_hex.clone(),
            escrow_note_hex: req.escrow_note_hex.clone(),
            escrow_position: 0,
            escrow_tx_hash: String::new(),
            cancel_auth_hash_hex: req.cancel_auth_hash_hex.clone(),
            maker_memo_ek_hex: req.maker_memo_ek_hex.clone(),
        };
        g.dex_intents
            .reserve_register_intent(&pre)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };

    let (resp, tx_hash) = match submit_preverified_pq_tx(&st, tx_bytes, req.encrypted_memos).await {
        Ok(v) => v,
        Err(e) => {
            if let Ok(mut g) = st.bridge.lock() {
                g.dex_intents.release_register_reservation(&reserved_id);
            }
            return Err(e);
        }
    };
    let escrow_pos = resp
        .first_output_pos
        .saturating_add(req.escrow_output_index as u64);

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let intent = g
        .dex_intents
        .register_intent_reserved(
            &reserved_id,
            reserved_expiry_height,
            penumbra_consensus_simplex::intents::RegisterDexIntentInput {
                maker_pq_addr: req.maker_pq_addr,
                input_denom: req.input_denom,
                output_denom: req.output_denom,
                input_amount: req.input_amount,
                min_output_amount: req.min_output_amount,
                current_height: resp.height,
                ttl_blocks: req.ttl_blocks,
                nonce_hex: req.nonce_hex,
                escrow_note_hex: req.escrow_note_hex,
                escrow_position: escrow_pos,
                escrow_tx_hash: tx_hash,
                cancel_auth_hash_hex: req.cancel_auth_hash_hex,
                maker_memo_ek_hex: req.maker_memo_ek_hex,
            },
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = g.dex_intents.save(&g.dex_intents_path);
    push_tape(
        &mut g,
        "intent",
        &format!("{}/{}", intent.input_denom, intent.output_denom),
        "open",
        format!(
            "Intent #{} opened (in={}, min_out={}, exp=#{})",
            &intent.intent_id[..8],
            intent.input_amount,
            intent.min_output_amount,
            intent.expiry_height
        ),
        None,
    );
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": intent,
        "block_height": resp.height,
    })))
}

async fn handle_dex_intent_fill(
    State(st): State<PqHttpState>,
    Json(mut req): Json<DexIntentFillRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for dex intent fill".to_string(),
        ));
    }
    req.solver_memo_ek_hex =
        validate_optional_mlkem_ek_hex(req.solver_memo_ek_hex.as_deref(), "solver_memo_ek_hex")?;
    if penumbra_pq_pool::PqAddress::from_penumbra2_string(req.solver_pq_addr.trim()).is_none() {
        return Err((StatusCode::BAD_REQUEST, "invalid solver_pq_addr".to_string()));
    }
    let tx_bytes = hex::decode(req.fill_tx_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid fill_tx_hex: {e}")))?;
    if tx_bytes.len() > 512 * 1024 {
        return Err((
            StatusCode::BAD_REQUEST,
            "PQ transaction exceeds 512 KB cap".to_string(),
        ));
    }
    let fill_tx: PqTransaction = postcard::from_bytes(&tx_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode fill_tx: {e:?}")))?;
    let maker_note_raw = hex::decode(req.maker_output_note_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid maker_output_note_hex: {e}")))?;
    let maker_note: PqNote = postcard::from_bytes(&maker_note_raw)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode maker_note: {e:?}")))?;

    let reserved = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let height = g.height;
        g.dex_intents
            .validate_and_reserve_fill(&req.intent_id, req.fill_output_amount, height)
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?
    };

    let release_res = |st: &PqHttpState, id: &str| {
        if let Ok(mut g) = st.bridge.lock() {
            g.dex_intents.release_reservation(id);
        }
    };

    let maker_addr = match penumbra_pq_pool::PqAddress::from_penumbra2_string(&reserved.maker_pq_addr) {
        Some(a) => a,
        None => {
            release_res(&st, &req.intent_id);
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "corrupt maker_pq_addr".to_string()));
        }
    };
    let expected_out_asset = asset_id_from_denom(&reserved.output_denom);
    if maker_note.address != maker_addr
        || maker_note.asset_id != expected_out_asset
        || maker_note.amount != req.fill_output_amount
        || fill_tx.body.output_commitments.get(req.maker_output_index)
            != Some(&maker_note.commitment())
    {
        release_res(&st, &req.intent_id);
        return Err((
            StatusCode::BAD_REQUEST,
            "maker_output_note does not match intent output or fill_tx commitment".to_string(),
        ));
    }

    let (fill_resp, fill_tx_hash) = match submit_preverified_pq_tx(&st, tx_bytes, req.encrypted_memos).await {
        Ok(ok) => ok,
        Err(e) => {
            release_res(&st, &req.intent_id);
            return Err(e);
        }
    };
    let maker_output_pos = fill_resp
        .first_output_pos
        .saturating_add(req.maker_output_index as u64);

    let rseed_tag = format!("fill:{}:{}", reserved.intent_id, fill_resp.height);
    let (solver_payout_note_hex, solver_payout_position, release_tx_hash, release_height) =
        match release_escrow_note_to(
            &st,
            &reserved.escrow_note_hex,
            reserved.escrow_position,
            &req.solver_pq_addr,
            rseed_tag.as_bytes(),
            &reserved.input_denom,
            req.solver_memo_ek_hex.as_deref(),
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                // fill_tx already committed on-chain; never reset back to Open (would allow
                // double-fill or maker cancel after solver paid). Mark PendingRelease instead.
                if let Ok(mut g) = st.bridge.lock() {
                    g.dex_intents.set_solver_memo_ek(
                        &req.intent_id,
                        req.solver_memo_ek_hex.clone(),
                    );
                    let _ = g.dex_intents.mark_pending_release(
                        &req.intent_id,
                        req.solver_pq_addr.clone(),
                        req.solver_label.clone(),
                        req.fill_output_amount,
                        fill_tx_hash.clone(),
                        fill_resp.height,
                    );
                    let _ = g.dex_intents.save(&g.dex_intents_path);
                }
                return Err(e);
            }
        };

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let mut filled = g
        .dex_intents
        .complete_fill(
            &req.intent_id,
            req.solver_pq_addr,
            req.solver_label,
            req.fill_output_amount,
            fill_tx_hash,
            release_tx_hash,
            release_height,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = g.dex_intents.save(&g.dex_intents_path);
    push_tape(
        &mut g,
        "intent",
        &format!("{}/{}", filled.input_denom, filled.output_denom),
        filled.solver_label.as_deref().unwrap_or("jit-solver"),
        format!(
            "JIT-filled #{} by {} (+{} bps vs min, out={}, h=#{})",
            &filled.intent_id[..8],
            filled.solver_label.as_deref().unwrap_or("solver"),
            filled.improvement_bps.unwrap_or(0),
            req.fill_output_amount,
            release_height
        ),
        None,
    );
    filled.escrow_note_hex.clear();
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": filled,
        "maker_output_position": maker_output_pos,
        "solver_payout_note_hex": solver_payout_note_hex,
        "solver_payout_position": solver_payout_position,
    })))
}

async fn handle_dex_intent_cancel(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<DexIntentCancelRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for dex intent cancel".to_string(),
        ));
    }
    let is_priv = require_privileged_caller(peer, &headers, st.admin_token.as_deref()).is_ok();
    let (reserved, expired) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let height = g.height;
        g.dex_intents
            .validate_and_reserve_cancel_auth(
                &req.intent_id,
                &req.caller_pq_addr,
                req.cancel_preimage_hex.as_deref(),
                is_priv,
                height,
            )
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?
    };
    let rseed_tag = format!("cancel:{}:{}", reserved.intent_id, expired);
    let (refund_note_hex, refund_position, refund_tx_hash, _) = match release_escrow_note_to(
        &st,
        &reserved.escrow_note_hex,
        reserved.escrow_position,
        &reserved.maker_pq_addr,
        rseed_tag.as_bytes(),
        &reserved.input_denom,
        reserved.maker_memo_ek_hex.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            if let Ok(mut g) = st.bridge.lock() {
                g.dex_intents.release_reservation(&req.intent_id);
            }
            return Err(e);
        }
    };
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    g.dex_intents
        .set_release_note_hex(&req.intent_id, refund_note_hex.clone());
    let mut done = g
        .dex_intents
        .complete_cancel(&req.intent_id, expired)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = g.dex_intents.save(&g.dex_intents_path);
    done.escrow_note_hex.clear();
    done.release_note_hex = None;
    let exposed_refund_note = if is_priv || !expired {
        Some(refund_note_hex)
    } else {
        None
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": done,
        "refund_note_hex": exposed_refund_note,
        "refund_position": refund_position,
        "refund_tx_hash": refund_tx_hash,
    })))
}

#[derive(serde::Deserialize)]
struct DexIntentRetryReleaseRequest {
    intent_id: String,
    #[serde(default)]
    solver_memo_ek_hex: Option<String>,
}

async fn handle_dex_intent_retry_release(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<DexIntentRetryReleaseRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for dex intent retry release".to_string(),
        ));
    }
    let is_priv = require_privileged_caller(peer, &headers, st.admin_token.as_deref()).is_ok();
    let validated_req_ek =
        validate_optional_mlkem_ek_hex(req.solver_memo_ek_hex.as_deref(), "solver_memo_ek_hex")?;
    let reserved = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.dex_intents
            .begin_retry_release(&req.intent_id)
            .map_err(|e| (StatusCode::CONFLICT, e.to_string()))?
    };
    // Never allow an unprivileged caller to inject an arbitrary EK when none was bound at fill time.
    let eff_ek = if let Some(bound) = reserved.solver_memo_ek_hex.as_deref() {
        Some(bound)
    } else if is_priv {
        validated_req_ek.as_deref()
    } else {
        if let Ok(mut g) = st.bridge.lock() {
            g.dex_intents.release_reservation(&req.intent_id);
        }
        return Err((
            StatusCode::FORBIDDEN,
            "retry-release requires privileged caller when no solver_memo_ek_hex was bound at fill time"
                .to_string(),
        ));
    };
    let solver_addr = reserved
        .filled_by
        .as_deref()
        .ok_or_else(|| {
            if let Ok(mut g) = st.bridge.lock() {
                g.dex_intents.release_reservation(&req.intent_id);
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "pending_release intent missing filled_by".to_string(),
            )
        })?
        .to_string();
    let rseed_tag = format!("retry-release:{}", reserved.intent_id);
    let (out_note_hex, solver_payout_position, release_tx_hash, release_height) =
        match release_escrow_note_to(
            &st,
            &reserved.escrow_note_hex,
            reserved.escrow_position,
            &solver_addr,
            rseed_tag.as_bytes(),
            &reserved.input_denom,
            eff_ek,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                if let Ok(mut g) = st.bridge.lock() {
                    g.dex_intents.release_reservation(&req.intent_id);
                }
                return Err(e);
            }
        };
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    g.dex_intents
        .set_release_note_hex(&req.intent_id, out_note_hex.clone());
    let mut done = g
        .dex_intents
        .complete_retry_release(&req.intent_id, release_tx_hash.clone())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = g.dex_intents.save(&g.dex_intents_path);
    done.escrow_note_hex.clear();
    done.release_note_hex = None;
    let exposed_note = if is_priv { Some(out_note_hex) } else { None };
    Ok(Json(serde_json::json!({
        "ok": true,
        "intent": done,
        "solver_payout_note_hex": exposed_note,
        "solver_payout_position": solver_payout_position,
        "release_tx_hash": release_tx_hash,
        "release_height": release_height,
    })))
}

// ---------------------------------------------------------------------------
// Multi-Sequencer Syndicate ZK Rollups (`/syndicates/rollups/*`)
// ---------------------------------------------------------------------------

fn default_true_bool() -> bool {
    true
}

async fn forward_rollup_post_to_upstream(
    upstream: &str,
    path: &str,
    body: serde_json::Value,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let url = format!("{}{}", upstream.trim_end_matches('/'), path);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let resp = client
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|_| (StatusCode::BAD_GATEWAY, "upstream forward failed".to_string()))?;
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let raw = read_bounded_response_bytes(resp, 2 * 1024 * 1024)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if !status.is_success() {
        return Err((status, text));
    }
    let parsed: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| (StatusCode::BAD_GATEWAY, "upstream json decode failed".to_string()))?;
    Ok(Json(parsed))
}

fn resolve_rollup_bond_asset(
    launchpad: &TokenLaunchpad,
    rec: &penumbra_consensus_simplex::syndicate_rollup::SyndicateRollupRecord,
) -> (String, Hash32) {
    if let (Some(ref d), Some(ref h)) = (&rec.bond_denom, &rec.bond_asset_id_hex) {
        if let Ok(raw) = hex::decode(h.trim()) {
            if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                return (d.clone(), arr);
            }
        }
    }
    resolve_syndicate_bond_asset(launchpad, &rec.share_token_id)
}

fn resolve_syndicate_bond_asset(launchpad: &TokenLaunchpad, share_token_id: &str) -> (String, Hash32) {
    let key = share_token_id.trim();
    let matched = launchpad.tokens.get(key).or_else(|| {
        launchpad.tokens.values().find(|t| {
            t.symbol.eq_ignore_ascii_case(key)
                || t.asset_id.eq_ignore_ascii_case(key)
                || format!("tf/{}/{}", t.token_id, t.symbol).eq_ignore_ascii_case(key)
        })
    });
    if let Some(t) = matched {
        let denom = format!("tf/{}/{}", t.token_id, t.symbol);
        let asset_id = decode_hex_32(&t.asset_id).unwrap_or_else(|_| asset_id_from_denom(&denom));
        (denom, asset_id)
    } else {
        (key.to_string(), asset_id_from_denom(key))
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupRegisterRequest {
    rollup_id: String,
    slug: String,
    #[serde(alias = "voc_token_id")]
    share_token_id: String,
    program_id_hex: String,
    genesis_state_root_hex: String,
    #[serde(default)]
    min_collator_bond_micro: u64,
    #[serde(default)]
    treasury_escrow_cap_micro: u64,
    #[serde(default)]
    treasury_pq_addr: String,
    #[serde(default = "default_true_bool")]
    require_funded_vault: bool,
    #[serde(default)]
    escape_hatch_delay_blocks: u64,
    #[serde(default)]
    permissionless_fallback_blocks: u64,
    initial_collators: Vec<penumbra_consensus_simplex::syndicate_rollup::CollatorEntry>,
    #[serde(default)]
    genesis_state_words: Option<Vec<u32>>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupDepositRequest {
    rollup_id: String,
    sender_pq_addr: String,
    denom: String,
    amount_micro: u64,
    #[serde(default)]
    memo: String,
    deposit_tx_hex: String,
    deposit_note_hex: String,
    #[serde(default)]
    deposit_output_index: usize,
    #[serde(default)]
    user_nonce_hex: Option<String>,
    #[serde(default)]
    sender_ek_hex: Option<String>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupForceExitRequest {
    rollup_id: String,
    inbox_seq: u64,
}

const MAX_ROLLUP_CONSENSUS_TX_BYTES: usize = 1024 * 1024;
const MAX_ROLLUP_ZK_PROOFS_PER_BLOCK: usize = 8;

async fn submit_rollup_consensus_tx(
    st: &PqHttpState,
    tx: penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx,
) -> std::result::Result<PqSubmitTxResponse, (StatusCode, String)> {
    let encoded = penumbra_consensus_simplex::syndicate_rollup::encode_rollup_consensus_tx(&tx)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if encoded.len() > MAX_ROLLUP_CONSENSUS_TX_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "rollup consensus tx ({} B) exceeds max {MAX_ROLLUP_CONSENSUS_TX_BYTES} B",
                encoded.len()
            ),
        ));
    }
    let (reply_tx, reply_rx) = oneshot::channel();
    st.pq_submit
        .send(PendingPqTx {
            tx_bytes: encoded,
            encrypted_memos: Vec::new(),
            swap_recipient: None,
            reply: reply_tx,
        })
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "simplex block driver stopped".to_string(),
            )
        })?;
    let resp = tokio::time::timeout(Duration::from_secs(20), reply_rx)
        .await
        .map_err(|_| {
            (
                StatusCode::GATEWAY_TIMEOUT,
                "timed out waiting for Simplex block finality".to_string(),
            )
        })?
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "simplex reply channel dropped".to_string(),
            )
        })?;
    if !resp.ok {
        return Err((
            StatusCode::CONFLICT,
            resp.error
                .unwrap_or_else(|| "rollup consensus tx rejected".to_string()),
        ));
    }
    Ok(resp)
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupAddCollatorRequest {
    rollup_id: String,
    collator: penumbra_consensus_simplex::syndicate_rollup::CollatorEntry,
    #[serde(default)]
    bond_tx_hex: Option<String>,
    #[serde(default)]
    bond_note_hex: Option<String>,
    #[serde(default)]
    bond_output_index: Option<usize>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupUnbondRequest {
    rollup_id: String,
    collator_id: String,
    sig: penumbra_consensus_simplex::syndicate_rollup::CollatorBlockSig,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupClaimUnbondRequest {
    rollup_id: String,
    collator_id: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupSlashRequest {
    rollup_id: String,
    rollup_height: u64,
    collator_id: String,
    header_a: penumbra_consensus_simplex::syndicate_rollup::RollupSignedHeaderPreimage,
    sig_a: penumbra_consensus_simplex::syndicate_rollup::CollatorBlockSig,
    header_b: penumbra_consensus_simplex::syndicate_rollup::RollupSignedHeaderPreimage,
    sig_b: penumbra_consensus_simplex::syndicate_rollup::CollatorBlockSig,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SyndicateRollupSubmitBlockRequest {
    rollup_id: String,
    rollup_height: u64,
    l1_height: u64,
    prev_state_root_hex: String,
    new_state_root_hex: String,
    da_blob_hash_hex: String,
    program_id_hex: String,
    collator_id: String,
    #[serde(default)]
    settlement_deltas: Vec<penumbra_consensus_simplex::syndicate_rollup::SettlementDelta>,
    #[serde(default)]
    sig: penumbra_consensus_simplex::syndicate_rollup::CollatorBlockSig,
    #[serde(default)]
    zk_proof_b64: Option<String>,
    #[serde(default)]
    next_program_id_hex: Option<String>,
    #[serde(default)]
    next_collators: Option<Vec<penumbra_consensus_simplex::syndicate_rollup::CollatorEntry>>,
    #[serde(default)]
    consumed_inbox_seq: u64,
    #[serde(default)]
    permissionless_fallback: bool,
}

async fn handle_syndicate_rollups_list(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st.bridge.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let h = g.height;
    let list: Vec<serde_json::Value> = g
        .syndicate_rollups
        .rollups
        .values()
        .map(|rec| {
            serde_json::json!({
                "rollup_id": rec.rollup_id,
                "slug": rec.slug,
                "share_token_id": rec.share_token_id,
                "program_id_hex": rec.program_id_hex,
                "finalized_height": rec.finalized_height,
                "finalized_state_root_hex": rec.finalized_state_root_hex,
                "last_l1_height": rec.last_l1_height,
                "min_collator_bond_micro": rec.min_collator_bond_micro,
                "treasury_escrow_cap_micro": rec.treasury_escrow_cap_micro,
                "treasury_disbursed_micro": rec.treasury_disbursed_micro,
                "treasury_pq_addr": rec.treasury_pq_addr,
                "require_funded_vault": rec.require_funded_vault,
                "consumed_inbox_seq": rec.consumed_inbox_seq,
                "next_inbox_seq": rec.next_inbox_seq,
                "inbox_count": rec.inbox.len(),
                "active_inbox_count": rec.inbox.iter().filter(|e| !e.force_exited).count(),
                "collator_count": rec.collators.len(),
                "active_collator_count": rec.collators.iter().filter(|c| c.active && !c.slashed).count(),
                "finalized_blocks_count": rec.finalized_blocks.len(),
                "pending_unbonds_count": rec.pending_unbonds.len(),
                "slashed_collators_count": rec.slashed_collators.len(),
                "permissionless_fallback_open": rec.is_permissionless_fallback_open(h),
                "overdue_inbox_seq": rec.overdue_inbox_seq(h),
                "vault_balances_micro": rec.vault_balances_micro,
                "pending_inbox_escrow_micro": rec.pending_inbox_escrow_micro,
                "settled_vault_balances_micro": rec.settled_vault_balances_micro,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "l1_height": h,
        "bond_escrow_mode": "keyless-per-rollup",
        "count": list.len(),
        "rollups": list,
    })))
}

async fn handle_syndicate_rollup_get(
    State(st): State<PqHttpState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let h = g.height;
    let rec = g
        .syndicate_rollups
        .rollups
        .get(id.trim())
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("rollup '{id}' not found")))?;
    let (primary, fallback) = rec.expected_collators(h);
    let bond_vault_pq_addr = penumbra_consensus_simplex::syndicate_rollup::rollup_bond_vault_address(
        &g.chain_id,
        &rec.rollup_id,
    )
    .to_penumbra2_string();
    let (bond_denom, bond_asset_id) = resolve_rollup_bond_asset(&g.launchpad, rec);
    let vault_pq_addr = penumbra_consensus_simplex::syndicate_rollup::rollup_vault_address(
        &g.chain_id,
        &rec.rollup_id,
    )
    .to_penumbra2_string();
    let da_heights: Vec<u64> = rec.da_batches.keys().copied().collect();
    // Bounded compact view: strip ML-KEM-768 EK blobs and cap inbox/finalized_blocks slices.
    let total_inbox_count = rec.inbox.len();
    let inbox_tail: Vec<serde_json::Value> = rec
        .inbox
        .iter()
        .rev()
        .take(64)
        .rev()
        .map(|e| {
            serde_json::json!({
                "seq": e.seq,
                "sender_pq_addr": e.sender_pq_addr,
                "denom": e.denom,
                "amount_micro": e.amount_micro,
                "memo": e.memo,
                "deposited_l1_height": e.deposited_l1_height,
                "deposit_tx_hash": e.deposit_tx_hash,
                "force_exited": e.force_exited,
                "has_sender_ek": e.sender_ek_hex.is_some(),
            })
        })
        .collect();
    let total_finalized_blocks = rec.finalized_blocks.len();
    let blocks_tail: Vec<serde_json::Value> = rec
        .finalized_blocks
        .iter()
        .rev()
        .take(16)
        .rev()
        .map(|b| {
            let deltas: Vec<serde_json::Value> = b
                .settlement_deltas
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "recipient_pq_addr": d.recipient_pq_addr,
                        "denom": d.denom,
                        "amount_micro": d.amount_micro,
                        "memo": d.memo,
                        "has_recipient_ek": d.recipient_ek_hex.is_some(),
                    })
                })
                .collect();
            serde_json::json!({
                "rollup_height": b.rollup_height,
                "l1_height": b.l1_height,
                "prev_state_root_hex": b.prev_state_root_hex,
                "new_state_root_hex": b.new_state_root_hex,
                "da_blob_hash_hex": b.da_blob_hash_hex,
                "program_id_hex": b.program_id_hex,
                "collator_id": b.collator_id,
                "header_hash_hex": b.header_hash_hex,
                "consumed_inbox_seq": b.consumed_inbox_seq,
                "zoda_root_hex": b.zoda_root_hex,
                "settlement_deltas": deltas,
            })
        })
        .collect();
    let compact_rollup = serde_json::json!({
        "rollup_id": rec.rollup_id,
        "slug": rec.slug,
        "share_token_id": rec.share_token_id,
        "program_id_hex": rec.program_id_hex,
        "finalized_height": rec.finalized_height,
        "finalized_state_root_hex": rec.finalized_state_root_hex,
        "last_l1_height": rec.last_l1_height,
        "min_collator_bond_micro": rec.min_collator_bond_micro,
        "treasury_escrow_cap_micro": rec.treasury_escrow_cap_micro,
        "treasury_disbursed_micro": rec.treasury_disbursed_micro,
        "treasury_pq_addr": rec.treasury_pq_addr,
        "require_funded_vault": rec.require_funded_vault,
        "consumed_inbox_seq": rec.consumed_inbox_seq,
        "next_inbox_seq": rec.next_inbox_seq,
        "collators": rec.collators,
        "pending_unbonds": rec.pending_unbonds,
        "slashed_collators": rec.slashed_collators,
        "equivocation_slashes": rec.equivocation_slashes,
        "total_inbox_count": total_inbox_count,
        "inbox": inbox_tail,
        "total_finalized_blocks": total_finalized_blocks,
        "finalized_blocks": blocks_tail,
    });
    Ok(Json(serde_json::json!({
        "l1_height": h,
        "bond_escrow_mode": "keyless-per-rollup",
        "bond_escrow_pq_addr": bond_vault_pq_addr,
        "bond_vault_pq_addr": bond_vault_pq_addr,
        "vault_pq_addr": vault_pq_addr,
        "vault_balances_micro": rec.vault_balances_micro,
        "pending_inbox_escrow_micro": rec.pending_inbox_escrow_micro,
        "settled_vault_balances_micro": rec.settled_vault_balances_micro,
        "consumed_inbox_seq": rec.consumed_inbox_seq,
        "next_inbox_seq": rec.next_inbox_seq,
        "escape_hatch_delay_blocks": rec.effective_escape_hatch_delay_blocks(),
        "permissionless_fallback_blocks": rec.effective_permissionless_fallback_blocks(),
        "permissionless_fallback_open": rec.is_permissionless_fallback_open(h),
        "overdue_inbox_seq": rec.overdue_inbox_seq(h),
        "latest_state_words": rec.latest_state_words,
        "da_heights": da_heights,
        "bond_denom": bond_denom,
        "bond_asset_id_hex": hex::encode(bond_asset_id),
        "aura_primary_collator": primary,
        "aura_fallback_collator": fallback,
        "zk_policy": "ligerito-rv32i-release128",
        "rollup": compact_rollup,
    })))
}

async fn handle_syndicate_rollup_register(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupRegisterRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/register", body).await;
    }
    let rollup_id = req.rollup_id.trim().to_string();
    let l1_height = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.height
    };
    let input = penumbra_consensus_simplex::syndicate_rollup::RegisterRollupInput {
        rollup_id: req.rollup_id,
        slug: req.slug,
        share_token_id: req.share_token_id,
        program_id_hex: req.program_id_hex,
        genesis_state_root_hex: req.genesis_state_root_hex,
        min_collator_bond_micro: req.min_collator_bond_micro,
        treasury_escrow_cap_micro: req.treasury_escrow_cap_micro,
        treasury_pq_addr: req.treasury_pq_addr,
        require_funded_vault: req.require_funded_vault,
        escape_hatch_delay_blocks: req.escape_hatch_delay_blocks,
        permissionless_fallback_blocks: req.permissionless_fallback_blocks,
        initial_collators: req.initial_collators,
        l1_height,
        genesis_state_words: req.genesis_state_words,
    };
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::RegisterRollup(input),
    )
    .await?;
    let (rec, vault_pq_addr, bond_vault_pq_addr) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let r = g.syndicate_rollups.rollups.get(&rollup_id).cloned().ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("rollup '{rollup_id}' missing after consensus commit"),
            )
        })?;
        let va = penumbra_consensus_simplex::syndicate_rollup::rollup_vault_address(
            &g.chain_id,
            &rollup_id,
        )
        .to_penumbra2_string();
        let bva = penumbra_consensus_simplex::syndicate_rollup::rollup_bond_vault_address(
            &g.chain_id,
            &rollup_id,
        )
        .to_penumbra2_string();
        (r, va, bva)
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "vault_pq_addr": vault_pq_addr,
        "bond_vault_pq_addr": bond_vault_pq_addr,
        "rollup": rec,
    })))
}

async fn handle_syndicate_rollup_deposit(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupDepositRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/deposit", body).await;
    }
    let rollup_id = req.rollup_id.trim().to_string();
    let denom_clean = req.denom.trim().to_string();
    if denom_clean.is_empty()
        || denom_clean.len() > penumbra_consensus_simplex::syndicate_rollup::MAX_STR_FIELD_BYTES
        || denom_clean.as_bytes().contains(&0)
    {
        return Err((StatusCode::BAD_REQUEST, "invalid deposit denom".to_string()));
    }
    if req.memo.len() > penumbra_consensus_simplex::syndicate_rollup::MAX_MEMO_BYTES
        || req.memo.as_bytes().contains(&0)
    {
        return Err((StatusCode::BAD_REQUEST, "invalid deposit memo".to_string()));
    }
    let (chain_id, vault_addr, expected_asset_id) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        if !g.syndicate_rollups.rollups.contains_key(&rollup_id) {
            return Err((
                StatusCode::NOT_FOUND,
                format!("rollup '{rollup_id}' not found"),
            ));
        }
        (
            g.chain_id.clone(),
            penumbra_consensus_simplex::syndicate_rollup::rollup_vault_address(&g.chain_id, &rollup_id),
            asset_id_from_denom(&denom_clean),
        )
    };
    if penumbra_pq_pool::PqAddress::from_penumbra2_string(req.sender_pq_addr.trim()).is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid sender_pq_addr".to_string(),
        ));
    }
    if req.amount_micro == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            "amount_micro must be > 0".to_string(),
        ));
    }
    let tx_bytes = hex::decode(req.deposit_tx_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid deposit_tx_hex: {e}")))?;
    let note_bytes = hex::decode(req.deposit_note_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid deposit_note_hex: {e}")))?;
    let dep_tx: PqTransaction = postcard::from_bytes(&tx_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode deposit_tx: {e:?}")))?;
    let dep_note: PqNote = postcard::from_bytes(&note_bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode deposit_note: {e:?}")))?;
    let nonce_hex = req.user_nonce_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "user_nonce_hex (32-byte hex) is mandatory to bind deposit metadata against front-running".to_string(),
        )
    })?;
    let nonce = decode_hex_32(nonce_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid user_nonce_hex: {e}")))?;
    let sender_ek_clean = penumbra_consensus_simplex::syndicate_rollup::validate_optional_mlkem_ek_hex(
        req.sender_ek_hex,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let expected_rseed = penumbra_consensus_simplex::syndicate_rollup::derive_rollup_deposit_rseed(
        &chain_id,
        &rollup_id,
        req.sender_pq_addr.trim(),
        &req.memo,
        &nonce,
        sender_ek_clean.as_deref(),
    );
    if dep_note.rseed != expected_rseed {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit_note rseed does not bind (chain_id, rollup_id, sender_pq_addr, memo, user_nonce)".to_string(),
        ));
    }
    if !dep_tx.body.external_flows.is_empty() || !dep_tx.body.swaps.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit_tx cannot carry external_flows or swaps".to_string(),
        ));
    }
    if dep_note.address != vault_addr
        || dep_note.asset_id != expected_asset_id
        || dep_note.amount != req.amount_micro
        || dep_tx.body.output_commitments.get(req.deposit_output_index)
            != Some(&dep_note.commitment())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "deposit_note must lock exact (denom, amount_micro) to rollup vault_pq_addr".to_string(),
        ));
    }
    let dep_tx_hash = hex::encode(dep_tx.body.effect_hash());
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::DepositInbox {
            rollup_id: rollup_id.clone(),
            sender_pq_addr: req.sender_pq_addr.trim().to_string(),
            denom: denom_clean,
            amount_micro: req.amount_micro,
            memo: req.memo,
            deposit_pq_tx_bytes: tx_bytes,
            deposit_note_bytes: note_bytes,
            deposit_output_index: req.deposit_output_index,
            user_nonce_hex: req.user_nonce_hex,
            sender_ek_hex: sender_ek_clean,
        },
    )
    .await?;
    let (entry, vault_balances, pending_escrow) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let rec = g.syndicate_rollups.rollups.get(&rollup_id).ok_or_else(|| {
            (StatusCode::NOT_FOUND, format!("rollup '{rollup_id}' not found"))
        })?;
        let matched = rec
            .inbox
            .iter()
            .rev()
            .find(|e| e.deposit_tx_hash == dep_tx_hash)
            .cloned();
        (
            matched,
            rec.vault_balances_micro.clone(),
            rec.pending_inbox_escrow_micro.clone(),
        )
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "entry": entry,
        "vault_balances_micro": vault_balances,
        "pending_inbox_escrow_micro": pending_escrow,
    })))
}

async fn handle_syndicate_rollup_force_exit(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupForceExitRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/force-exit", body).await;
    }
    let rollup_id = req.rollup_id.trim().to_string();
    {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.syndicate_rollups
            .validate_force_exit(&rollup_id, req.inbox_seq, g.height)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::ForceExit {
            rollup_id: rollup_id.clone(),
            inbox_seq: req.inbox_seq,
        },
    )
    .await?;
    let refunded_entry = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.syndicate_rollups
            .rollups
            .get(&rollup_id)
            .and_then(|r| r.inbox.iter().find(|e| e.seq == req.inbox_seq).cloned())
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "refunded_entry": refunded_entry,
        "note_position": resp.first_output_pos,
    })))
}

async fn handle_syndicate_rollup_da_get(
    State(st): State<PqHttpState>,
    axum::extract::Path((id, rheight)): axum::extract::Path<(String, u64)>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let rec = g
        .syndicate_rollups
        .rollups
        .get(id.trim())
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("rollup '{id}' not found")))?;
    let batch_words = rec
        .da_batches
        .get(&rheight)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("DA batch for height {rheight} not found")))?;
    let blk = rec
        .finalized_blocks
        .iter()
        .find(|b| b.rollup_height == rheight);
    let da_blob_hash_hex = blk
        .map(|b| b.da_blob_hash_hex.clone())
        .unwrap_or_else(|| penumbra_consensus_simplex::syndicate_rollup_zk::zk_da_blob_hash_hex(&batch_words));
    Ok(Json(serde_json::json!({
        "ok": true,
        "rollup_id": rec.rollup_id,
        "rollup_height": rheight,
        "da_blob_hash_hex": da_blob_hash_hex,
        "l1_height": blk.map(|b| b.l1_height),
        "zoda_root_hex": blk.and_then(|b| b.zoda_root_hex.clone()),
        "batch_words": batch_words,
    })))
}

async fn handle_syndicate_rollup_add_collator(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupAddCollatorRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/collator", body).await;
    }
    let rollup_id = req.rollup_id.trim().to_string();
    let (bond_vault_addr, bond_denom, bond_asset_id, min_bond) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let rec = g
            .syndicate_rollups
            .rollups
            .get(&rollup_id)
            .ok_or_else(|| (StatusCode::NOT_FOUND, format!("rollup '{rollup_id}' not found")))?;
        if rec.collators.iter().any(|c| c.collator_id == req.collator.collator_id.trim()) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("duplicate collator '{}'", req.collator.collator_id),
            ));
        }
        if req.collator.bond_micro < rec.min_collator_bond_micro {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "insufficient bond: got {}, min {}",
                    req.collator.bond_micro, rec.min_collator_bond_micro
                ),
            ));
        }
        let bva = penumbra_consensus_simplex::syndicate_rollup::rollup_bond_vault_address(
            &g.chain_id,
            &rollup_id,
        );
        let (denom, asset_id) = resolve_rollup_bond_asset(&g.launchpad, rec);
        (bva, denom, asset_id, rec.min_collator_bond_micro)
    };
    if min_bond > 0 && (req.bond_tx_hex.is_none() || req.bond_note_hex.is_none()) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("bond_tx_hex and bond_note_hex required when min_collator_bond_micro > 0 ('{bond_denom}')"),
        ));
    }
    let mut bond_pq_tx_bytes = None;
    let mut bond_note_bytes = None;
    let bond_output_index = req.bond_output_index.unwrap_or(0);
    if let (Some(tx_hex), Some(note_hex)) = (req.bond_tx_hex.as_deref(), req.bond_note_hex.as_deref()) {
        let tx_bytes = hex::decode(tx_hex.trim())
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid bond_tx_hex: {e}")))?;
        let note_raw = hex::decode(note_hex.trim())
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid bond_note_hex: {e}")))?;
        let bond_tx: PqTransaction = postcard::from_bytes(&tx_bytes)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode bond_tx: {e:?}")))?;
        let bond_note: PqNote = postcard::from_bytes(&note_raw)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode bond_note: {e:?}")))?;
        if !bond_tx.body.external_flows.is_empty() || !bond_tx.body.swaps.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "bond_tx cannot carry external_flows or swaps".to_string()));
        }
        if bond_note.address != bond_vault_addr
            || bond_note.asset_id != bond_asset_id
            || bond_note.amount != req.collator.bond_micro
            || bond_tx.body.output_commitments.get(bond_output_index) != Some(&bond_note.commitment())
        {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("bond_note must lock exact '{bond_denom}' bond_micro to bond_vault_pq_addr"),
            ));
        }
        bond_pq_tx_bytes = Some(tx_bytes);
        bond_note_bytes = Some(note_raw);
    }
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::AddCollator {
            rollup_id: rollup_id.clone(),
            collator: req.collator,
            bond_pq_tx_bytes,
            bond_note_bytes,
            bond_output_index,
        },
    )
    .await?;
    let rec = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.syndicate_rollups.rollups.get(&rollup_id).cloned()
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "rollup": rec,
    })))
}

async fn handle_syndicate_rollup_unbond(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupUnbondRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/unbond", body).await;
    }
    let rollup_id = req.rollup_id.trim().to_string();
    let collator_id = req.collator_id.trim().to_string();
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::RequestUnbond {
            rollup_id: rollup_id.clone(),
            collator_id: collator_id.clone(),
            sig: req.sig,
        },
    )
    .await?;
    let pending = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.syndicate_rollups
            .rollups
            .get(&rollup_id)
            .and_then(|r| r.pending_unbonds.iter().find(|u| u.collator_id == collator_id).cloned())
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "pending_unbond": pending,
    })))
}

async fn handle_syndicate_rollup_claim_unbond(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupClaimUnbondRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/claim-unbond", body).await;
    }
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::ClaimUnbond {
            rollup_id: req.rollup_id.trim().to_string(),
            collator_id: req.collator_id.trim().to_string(),
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "collator_id": req.collator_id.trim(),
        "refund_note_position": resp.first_output_pos,
    })))
}

async fn handle_syndicate_rollup_slash(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupSlashRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.submit_tx_limiter.allow() {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".to_string()));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/slash", body).await;
    }
    let resp = submit_rollup_consensus_tx(
        &st,
        penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::SubmitEquivocation {
            rollup_id: req.rollup_id.trim().to_string(),
            rollup_height: req.rollup_height,
            collator_id: req.collator_id.trim().to_string(),
            header_a: req.header_a,
            sig_a: req.sig_a,
            header_b: req.header_b,
            sig_b: req.sig_b,
        },
    )
    .await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "slashed_collator_id": req.collator_id.trim(),
    })))
}

async fn handle_syndicate_rollup_submit_block(
    State(st): State<PqHttpState>,
    Json(req): Json<SyndicateRollupSubmitBlockRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    use base64::Engine as _;
    use penumbra_consensus_simplex::syndicate_rollup_zk::{
        build_rollup_vm_statement, verify_rollup_zk_proof, AdmissionPolicy, RollupZkProof,
        RollupZkVerifyContext, MAX_ROLLUP_ZK_PROOF_BYTES,
    };

    if !st.submit_tx_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for rollup block submission".to_string(),
        ));
    }
    if let Some(ref upstream) = st.observer_bootstrap_url {
        let body = serde_json::to_value(&req).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        return forward_rollup_post_to_upstream(upstream, "/syndicates/rollups/submit-block", body).await;
    }

    let rollup_id_trim = req.rollup_id.trim().to_string();
    let target_rollup_height = req.rollup_height;
    let b64 = req.zk_proof_b64.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "all Syndicate Rollup blocks require a valid Ligerito-VM zk_proof_b64".to_string(),
        )
    })?;
    let trimmed = b64.trim();
    if trimmed.len() > MAX_ROLLUP_ZK_PROOF_BYTES * 4 / 3 + 16 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("zk_proof_b64 exceeds max allowed size ({MAX_ROLLUP_ZK_PROOF_BYTES} B raw)"),
        ));
    }
    if req.permissionless_fallback
        && (req.next_program_id_hex.is_some() || req.next_collators.is_some())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "permissionless fallback blocks cannot mutate program_id or collators".to_string(),
        ));
    }

    let snap = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let auth_h = g.height;
        let rec = g
            .syndicate_rollups
            .rollups
            .get(&rollup_id_trim)
            .ok_or_else(|| (StatusCode::NOT_FOUND, format!("rollup '{}' not found", req.rollup_id)))?;
        if req.rollup_height != rec.rollup_height + 1 {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "height mismatch: expected {}, got {}",
                    rec.rollup_height + 1,
                    req.rollup_height
                ),
            ));
        }
        if req.prev_state_root_hex.trim().to_ascii_lowercase() != rec.state_root_hex {
            return Err((StatusCode::BAD_REQUEST, "prev_state_root mismatch".to_string()));
        }
        if req.program_id_hex.trim().to_ascii_lowercase() != rec.program_id_hex {
            return Err((StatusCode::BAD_REQUEST, "program_id mismatch".to_string()));
        }
        if req.consumed_inbox_seq < rec.consumed_inbox_seq
            || req.consumed_inbox_seq > rec.next_inbox_seq
        {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "invalid consumed_inbox_seq: prev={}, got={}, max={}",
                    rec.consumed_inbox_seq, req.consumed_inbox_seq, rec.next_inbox_seq
                ),
            ));
        }
        if req.permissionless_fallback {
            if !rec.is_permissionless_fallback_open(auth_h) {
                let opens_at = rec
                    .last_l1_height
                    .saturating_add(rec.effective_permissionless_fallback_blocks());
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "permissionless fallback not open yet: opens at L1 height {opens_at} (current {auth_h})"
                    ),
                ));
            }
        } else {
            if req.l1_height > auth_h.saturating_add(2)
                || req.l1_height < rec.last_l1_height
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "invalid rollup l1_height {} (current {auth_h}, last {})",
                        req.l1_height, rec.last_l1_height
                    ),
                ));
            }
            let col = rec
                .collators
                .iter()
                .find(|c| c.collator_id == req.collator_id && c.active && !c.slashed)
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("unknown or inactive collator '{}'", req.collator_id),
                    )
                })?;
            if col.is_slot_used(req.sig.slot_idx) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("WOTS+C slot {} already used by '{}'", req.sig.slot_idx, req.collator_id),
                ));
            }
            let (primary, fallback) = rec.expected_collators(req.l1_height);
            let allowed = primary.as_deref() == Some(req.collator_id.as_str())
                || fallback.as_deref() == Some(req.collator_id.as_str());
            if !allowed {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "collator '{}' is not authorized Aura leader at L1 height {}",
                        req.collator_id, req.l1_height
                    ),
                ));
            }
            let hh = penumbra_consensus_simplex::syndicate_rollup::compute_rollup_header_hash_v2(
                &g.chain_id,
                &req.rollup_id,
                req.rollup_height,
                req.l1_height,
                &req.prev_state_root_hex,
                &req.new_state_root_hex,
                &req.da_blob_hash_hex,
                &req.program_id_hex,
                &req.collator_id,
                &req.settlement_deltas,
                req.next_program_id_hex.as_deref(),
                req.next_collators.as_deref(),
                req.consumed_inbox_seq,
            );
            if !penumbra_consensus_simplex::syndicate_rollup::verify_collator_sig_for_rollup(
                &g.chain_id,
                &req.rollup_id,
                col.entity_id,
                col.wots_epoch,
                &col.wots_root_hex,
                &hh,
                &req.sig,
            ) {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "invalid collator PQ WOTS+C signature".to_string(),
                ));
            }
        }
        let inbox_slice: Vec<_> = rec
            .inbox
            .iter()
            .filter(|e| e.seq > rec.consumed_inbox_seq && e.seq <= req.consumed_inbox_seq)
            .cloned()
            .collect();
        (
            g.chain_id.clone(),
            rec.program_id_hex.clone(),
            rec.state_root_hex.clone(),
            rec.remaining_cap_micro(),
            rec.consumed_inbox_seq,
            inbox_slice,
        )
    };

    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid zk_proof_b64: {e}")))?;
    // Pre-verify statement + full ZK proof before gossiping into Simplex P2P mempool.
    {
        let parsed: RollupZkProof = postcard::from_bytes(&decoded)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid RollupZkProof: {e:?}")))?;
        let RollupZkProof::LigeritoRv32i(ref p) = parsed;
        let ctx_check = RollupZkVerifyContext {
            chain_id: &snap.0,
            rollup_id: &rollup_id_trim,
            expected_program_id_hex: &snap.1,
            expected_prev_state_root_hex: &snap.2,
            new_state_root_hex: &req.new_state_root_hex,
            da_blob_hash_hex: &req.da_blob_hash_hex,
            rollup_height: req.rollup_height,
            remaining_cap_micro: snap.3,
            settlement_deltas: &req.settlement_deltas,
            next_program_id_hex: req.next_program_id_hex.as_deref(),
            next_collators: req.next_collators.as_deref(),
            prev_consumed_inbox_seq: snap.4,
            new_consumed_inbox_seq: req.consumed_inbox_seq,
            consumed_inbox_entries: &snap.5,
        };
        build_rollup_vm_statement(
            &ctx_check,
            &p.program,
            p.num_cycles,
            p.advice_words,
            &p.prev_state_words,
            &p.new_state_words,
            &p.batch_words,
            p.expected_final_regs,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid VM statement: {e}")))?;
        let dec_clone = decoded.clone();
        let chain_c = snap.0.clone();
        let rid_c = rollup_id_trim.clone();
        let prog_c = snap.1.clone();
        let prev_c = snap.2.clone();
        let new_c = req.new_state_root_hex.clone();
        let da_c = req.da_blob_hash_hex.clone();
        let rh = req.rollup_height;
        let cap_c = snap.3;
        let deltas_c = req.settlement_deltas.clone();
        let next_prog_c = req.next_program_id_hex.clone();
        let next_cols_c = req.next_collators.clone();
        let prev_seq = snap.4;
        let new_seq = req.consumed_inbox_seq;
        let inbox_c = snap.5.clone();
        tokio::task::spawn_blocking(move || {
            let ctx = RollupZkVerifyContext {
                chain_id: &chain_c,
                rollup_id: &rid_c,
                expected_program_id_hex: &prog_c,
                expected_prev_state_root_hex: &prev_c,
                new_state_root_hex: &new_c,
                da_blob_hash_hex: &da_c,
                rollup_height: rh,
                remaining_cap_micro: cap_c,
                settlement_deltas: &deltas_c,
                next_program_id_hex: next_prog_c.as_deref(),
                next_collators: next_cols_c.as_deref(),
                prev_consumed_inbox_seq: prev_seq,
                new_consumed_inbox_seq: new_seq,
                consumed_inbox_entries: &inbox_c,
            };
            verify_rollup_zk_proof(&ctx, &dec_clone, AdmissionPolicy::Release128)
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("zk verify join error: {e}")))?
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("ZK proof rejected: {e}")))?;
    }

    let consensus_tx = penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::SubmitBlock {
        input: penumbra_consensus_simplex::syndicate_rollup::SubmitRollupBlockInput {
            rollup_id: req.rollup_id.clone(),
            rollup_height: req.rollup_height,
            l1_height: req.l1_height,
            prev_state_root_hex: req.prev_state_root_hex,
            new_state_root_hex: req.new_state_root_hex,
            da_blob_hash_hex: req.da_blob_hash_hex,
            program_id_hex: req.program_id_hex,
            collator_id: req.collator_id,
            settlement_deltas: req.settlement_deltas,
            sig: req.sig,
            zk_proof_verified: false,
            zk_proof_mode: None,
            zk_proof_bytes: None,
            next_program_id_hex: req.next_program_id_hex,
            next_collators: req.next_collators,
            consumed_inbox_seq: req.consumed_inbox_seq,
            permissionless_fallback: req.permissionless_fallback,
        },
        zk_proof_bytes: Some(decoded),
    };

    let resp = submit_rollup_consensus_tx(&st, consensus_tx).await?;

    let header = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        let rec = g.syndicate_rollups.rollups.get(&rollup_id_trim).ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("rollup '{rollup_id_trim}' missing after block commit"),
            )
        })?;
        rec.finalized_blocks
            .iter()
            .rev()
            .find(|b| b.rollup_height == target_rollup_height)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("rollup block #{target_rollup_height} missing after commit"),
                )
            })?
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "l1_block_height": resp.height,
        "zoda_root": resp.zoda_root,
        "header": header,
    })))
}

async fn handle_stake_delegations(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let validators: Vec<serde_json::Value> = g
        .pool
        .delegated_by_validator
        .iter()
        .map(|(val_id, vp)| {
            serde_json::json!({
                "validator_id": hex::encode(val_id),
                "delegated_amount": vp.to_string(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "validators": validators })))
}

async fn handle_active_auctions(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let auctions: Vec<serde_json::Value> = g
        .pool
        .active_auctions
        .values()
        .map(|a| {
            serde_json::json!({
                "auction_id": hex::encode(a.auction_id),
                "input_asset": hex::encode(a.input_asset),
                "output_asset": hex::encode(a.output_asset),
                "input_amount": a.input_amount,
                "min_output": a.min_output,
                "max_output": a.max_output,
                "start_height": a.start_height,
                "end_height": a.end_height,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "active": auctions,
        "withdrawn_count": g.pool.withdrawn_auctions.len(),
    })))
}

async fn handle_launch_add_lp(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchAddLpRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let owner = req.owner.unwrap_or_else(|| "shielded_mm".to_string());
    g.launchpad
        .add_market_maker_lp(
            &req.token_id,
            owner.clone(),
            req.price_micro_quote,
            req.token_reserve,
            req.quote_reserve,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let tok = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    let summary = format!(
        "+LP @ {:.5} {} ({} tok / {:.2} {})",
        req.price_micro_quote as f64 / 1_000_000.0,
        tok.quote_asset,
        req.token_reserve,
        req.quote_reserve as f64 / 1_000_000.0,
        tok.quote_asset
    );
    push_tape(
        &mut g,
        "lp",
        &tok.symbol,
        &tok.quote_asset,
        summary,
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_registry_json(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<OnChainRegistrySnapshot>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.registry.snapshot()))
}

async fn handle_icon_blob(
    State(st): State<PqHttpState>,
    Path(icon_hash): Path<String>,
) -> impl IntoResponse {
    let Ok(g) = st.bridge.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(blob) = g.registry.get_verified_icon(icon_hash.trim()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, blob.mime.clone()),
            (
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable".to_string(),
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; sandbox".to_string(),
            ),
        ],
        blob.bytes.clone(),
    )
        .into_response()
}

async fn handle_launch_create(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchCreateRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;

    // Fail-closed reserved-ticker, ASCII symbol, name length, and icon checks BEFORE mutating launchpad state!
    let sym_upper = req.symbol.trim().to_uppercase();
    if sym_upper.is_empty()
        || sym_upper.len() > 12
        || !sym_upper.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "symbol must be 1..=12 ASCII alphanumeric characters".to_string(),
        ));
    }
    let clean_name = req.name.trim();
    if clean_name.is_empty() || clean_name.len() > 32 || clean_name.chars().any(|c| c.is_control()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "name must be 1..=32 printable characters".to_string(),
        ));
    }
    if RESERVED_TICKERS.contains(&sym_upper.as_str()) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("symbol '{sym_upper}' is reserved for canonical protocol/bridge assets"),
        ));
    }
    let icon_opt = req
        .icon_svg
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| ("image/svg+xml", s.as_bytes().to_vec()));
    if let Some((mime, ref bytes)) = icon_opt {
        penumbra_consensus_simplex::validate_and_hash_icon(mime, bytes)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }

    let params = TokenLaunchParams {
        name: req.name.clone(),
        symbol: req.symbol.clone(),
        quote_asset: req.quote_asset,
        total_supply: req.total_supply,
        start_price_micro: req.start_price_micro,
        end_price_micro: req.end_price_micro,
        curve: req.curve,
        num_positions: req.num_positions,
        fee_bps: req.fee_bps,
        charter_mode: req.charter_mode,
        subscription_target_quote: req.subscription_target_quote,
        permanent_treasury_bps: req.permanent_treasury_bps,
    };
    let tok = g
        .launchpad
        .launch_token(params, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let height = g.height;
    let zoda_root = Some(hex::encode(g.last_zoda_root));
    let desc = req
        .description
        .unwrap_or_else(|| format!("Fair-launch token ${} on Penumbra v2.", tok.symbol));
    if let Err(e) = g.registry.register_token_factory_asset(
        &tok.token_id,
        &tok.asset_id,
        &tok.symbol,
        &tok.name,
        &desc,
        icon_opt,
        zoda_root,
        height,
    ) {
        g.launchpad.tokens.remove(&tok.token_id);
        return Err((StatusCode::BAD_REQUEST, e.to_string()));
    }
    let tape_msg = if tok.charter_mode == CharterMode::PermanentCapital {
        let mid = format!("{}-{}", tok.symbol, tok.quote_asset);
        g.perps.register_market(
            &mid,
            &tok.symbol,
            &tok.quote_asset,
            tok.spot_price_micro,
            5,
            Some(tok.token_id.clone()),
        );
        format!("Chartered permanent-capital ${} · open subscription", tok.symbol)
    } else {
        format!("Fair launched ${} · LP burned", tok.symbol)
    };
    push_tape(
        &mut g,
        "launch",
        &tok.symbol,
        &tok.quote_asset,
        tape_msg,
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_launch_subscribe(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchSubscribeRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let quote_asset_str = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .map(|t| t.quote_asset.clone())
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    let tid_hash = penumbra_pq_pool::syndicate_token_hash(&req.token_id);
    if let Some(ref h) = req.token_id_hash_hex {
        if !h.trim().is_empty() {
            let parsed = decode_hex_32(h).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            if parsed != tid_hash {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "token_id_hash_hex does not match target syndicate token_id".to_string(),
                ));
            }
        }
    }
    let quote_asset_id = asset_id_from_denom(canonical_market_denom(&quote_asset_str));
    let onchain_total = g
        .pool
        .syndicate_treasuries
        .get(&(tid_hash, quote_asset_id))
        .copied()
        .unwrap_or(0);
    let already_accounted = g
        .syndicate_treasury_accounted
        .get(&(tid_hash, quote_asset_id))
        .copied()
        .unwrap_or(0);
    let uncredited = onchain_total.saturating_sub(already_accounted);
    if uncredited < req.quote_amount as u128 {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Syndicate subscription must be funded by a real on-chain SyndicateSubscribe PqTransaction via Zafu (uncredited on-chain deposit: {}, required: {}).",
                uncredited, req.quote_amount
            ),
        ));
    }

    let height = g.height;
    let entry = g
        .launchpad
        .subscribe_voc_ipo(
            &req.token_id,
            req.subscriber.unwrap_or_else(|| "shielded-subscriber".to_string()),
            req.quote_amount,
            height,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    *g.syndicate_treasury_accounted
        .entry((tid_hash, quote_asset_id))
        .or_default() = already_accounted.saturating_add(req.quote_amount as u128);
    let tok = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    push_tape(
        &mut g,
        "ipo",
        &tok.symbol,
        &tok.quote_asset,
        format!(
            "Shielded subscription {:.2} {} -> {} ${} shares (on-chain keyless treasury)",
            entry.quote_committed as f64 / 1_000_000.0,
            tok.quote_asset,
            entry.shares_allocated,
            tok.symbol
        ),
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_launch_finalize(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchFinalizeRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let _ = g
        .launchpad
        .finalize_voc_subscription(&req.token_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let tok = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    push_tape(
        &mut g,
        "ipo",
        &tok.symbol,
        &tok.quote_asset,
        format!("Finalized ${} charter subscription · secondary market live", tok.symbol),
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_launch_derivative_open(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LaunchOpenDerivativeRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let pos = g
        .launchpad
        .open_derivative(
            &req.token_id,
            req.kind,
            req.owner.unwrap_or_else(|| "shielded-trader".to_string()),
            req.shares,
            req.strike_price_micro,
            req.collateral_micro,
            req.duration_blocks,
            height,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let tok = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    push_tape(
        &mut g,
        "deriv",
        &tok.symbol,
        &tok.quote_asset,
        format!(
            "Opened {:?} #{} ({} ${}, isolated collateral {:.2} {})",
            pos.kind,
            pos.id,
            pos.shares,
            tok.symbol,
            pos.collateral_locked_micro as f64 / 1_000_000.0,
            tok.quote_asset
        ),
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_launch_derivative_settle(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LaunchSettleDerivativeRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let pos = g
        .launchpad
        .settle_derivative(&req.token_id, req.position_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let tok = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    push_tape(
        &mut g,
        "deriv",
        &tok.symbol,
        &tok.quote_asset,
        format!(
            "Settled #{} ({}) PnL {:+.2} {}",
            pos.id,
            pos.status,
            pos.realized_pnl_micro as f64 / 1_000_000.0,
            tok.quote_asset
        ),
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_launch_attach_legal(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LaunchAttachLegalRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let tok = g
        .launchpad
        .attest_legal_entity(
            &req.token_id,
            req.jurisdiction,
            req.entity_name,
            req.file_number,
            req.registered_agent,
            req.formation_order_id,
            height,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some(ref le) = tok.legal_entity {
        push_tape(
            &mut g,
            "legal",
            &tok.symbol,
            &tok.quote_asset,
            format!(
                "Legal wrapper attested: {} ({}, #{})",
                le.entity_name, le.jurisdiction, le.file_number
            ),
            Some(tok.token_id.clone()),
        );
    }
    Ok(Json(tok))
}

async fn handle_launch_treasury_allocate(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LaunchTreasuryAllocateRequest>,
) -> std::result::Result<Json<LaunchedToken>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let tok = g
        .launchpad
        .allocate_treasury_asset(&req.token_id, &req.asset_symbol, req.quote_amount)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    push_tape(
        &mut g,
        "treasury",
        &tok.symbol,
        &tok.quote_asset,
        format!(
            "Co-owned treasury acquired {:.2} {} of {} (NAV {:.2} {})",
            req.quote_amount as f64 / 1_000_000.0,
            tok.quote_asset,
            req.asset_symbol.to_uppercase(),
            tok.total_nav_quote_micro as f64 / 1_000_000.0,
            tok.quote_asset
        ),
        Some(tok.token_id.clone()),
    );
    Ok(Json(tok))
}

async fn handle_launch_trade(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LaunchTradeRequest>,
) -> std::result::Result<Json<LaunchTradeResponse>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let trader = req.trader.unwrap_or_else(|| "shielded_user".to_string());
    let mut orders = Vec::new();
    if req.is_buy && req.simulate_sniper_race.unwrap_or(false) {
        orders.push(BatchOrder {
            trader: "mev_sniper_bot".to_string(),
            is_buy: true,
            amount_in: req.amount_in,
        });
    }
    orders.push(BatchOrder {
        trader,
        is_buy: req.is_buy,
        amount_in: req.amount_in,
    });
    let fills = g
        .launchpad
        .execute_uniform_slot_batch(&req.token_id, &orders, height)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let token = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "token not found".to_string()))?;
    // Auto-graduate to Verified tier in the on-chain registry once bonding curve completes!
    if token.progress_pct >= 99.9 {
        let _ = g.registry.promote_to_verified(&token.asset_id);
    }
    // Keep any matching Syndicate Perp market mark price & anonymous liquidation buckets synced with spot!
    let perp_mkt_id = format!("{}-{}", token.symbol, token.quote_asset);
    let _ = g.perps.update_mark_and_sweep(&perp_mkt_id, token.spot_price_micro);
    if let Some(last) = fills.last() {
        let side = if last.is_buy { "buy" } else { "sell" };
        let summary = if last.is_buy {
            format!(
                "{:.2} {} -> {} ${}",
                last.amount_in as f64 / 1_000_000.0,
                token.quote_asset,
                last.amount_out,
                token.symbol
            )
        } else {
            format!(
                "{} ${} -> {:.2} {}",
                last.amount_in,
                token.symbol,
                last.amount_out as f64 / 1_000_000.0,
                token.quote_asset
            )
        };
        push_tape(
            &mut g,
            side,
            &token.symbol,
            &token.quote_asset,
            summary,
            Some(token.token_id.clone()),
        );
    }
    Ok(Json(LaunchTradeResponse { fills, token }))
}

async fn handle_launch_propose(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchProposeRequest>,
) -> std::result::Result<Json<TokenProposal>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let prop = g
        .launchpad
        .create_proposal(&req.token_id, req.title, req.description, req.action)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(prop))
}

async fn handle_launch_vote(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchVoteRequest>,
) -> std::result::Result<Json<TokenProposal>, (StatusCode, String)> {
    if st.mainnet_mode {
        return Err((
            StatusCode::FORBIDDEN,
            "unauthenticated HTTP launchpad votes are disabled in mainnet mode; submit a ZK CompanyProposalVote transaction".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let nf = blake3_hash(
        b"penumbra2-shielded-gov-vote-nf",
        format!("{}:{}:{}", req.token_id, req.proposal_id, req.voter_secret_tag).as_bytes(),
    );
    let prop = g
        .launchpad
        .cast_shielded_vote(&req.token_id, req.proposal_id, nf, req.voting_power, req.support)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(prop))
}

async fn handle_launch_execute(
    State(st): State<PqHttpState>,
    Json(req): Json<LaunchExecuteRequest>,
) -> std::result::Result<Json<TokenProposal>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let prop = g
        .launchpad
        .execute_proposal(&req.token_id, req.proposal_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some((sym, quote)) = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .map(|t| (t.symbol.clone(), t.quote_asset.clone()))
    {
        push_tape(
            &mut g,
            "gov",
            &sym,
            &quote,
            format!("Executed #{} · {}", prop.id, prop.title),
            Some(req.token_id),
        );
    }
    Ok(Json(prop))
}

#[derive(Debug, serde::Deserialize)]
struct MarketBuyRequest {
    listing_id: String,
    #[serde(default)]
    buyer_label: Option<String>,
    #[serde(default)]
    buyer_pq_addr: Option<String>,
    #[serde(default)]
    escrow_id_hex: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MarketConfirmRequest {
    order_id: String,
    #[serde(default)]
    escrow_id_hex: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MarketDisputeRequest {
    order_id: String,
    reason: Option<String>,
    #[serde(default)]
    evidence: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MarketProposeSplitRequest {
    order_id: String,
    proposer: Option<String>,
    buyer_bps: u16,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MarketAcceptSplitRequest {
    order_id: String,
    acceptor: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MarketOrderIdRequest {
    order_id: String,
}

#[derive(Debug, serde::Deserialize)]
struct MarketEvidenceRequest {
    order_id: String,
    submitter: Option<String>,
    summary: String,
}

#[derive(Debug, serde::Deserialize)]
struct MarketJurorRegisterRequest {
    handle: String,
    #[serde(default)]
    subcourts: Vec<String>,
    stake_um_micro: u64,
    #[serde(default)]
    is_validator_desk: bool,
}

#[derive(Debug, serde::Deserialize)]
struct MarketJurorCommitRequest {
    order_id: String,
    juror_id: String,
    commit_hash: String,
}

#[derive(Debug, serde::Deserialize)]
struct MarketJurorRevealRequest {
    order_id: String,
    juror_id: String,
    ruling_code: u8,
    salt: String,
    #[serde(default)]
    justification: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct MarketAppealFundRequest {
    order_id: String,
    side: String,
    funder: Option<String>,
    amount_um_micro: u64,
}

#[derive(Debug, serde::Deserialize)]
struct MarketReviewRequest {
    order_id: String,
    review_token: String,
    stars: u8,
    comment: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct MarketListResponse {
    listings: Vec<EncryptedListing>,
    orders: Vec<MarketOrder>,
    vendors: Vec<VendorProfile>,
    subcourts: Vec<SubcourtInfo>,
    jurors: Vec<JurorProfile>,
    guilds: Vec<SyndicateGuild>,
    governance_config: EscrowGovernanceConfig,
    float_metrics: EscrowFloatMetrics,
    zoda_vss_k: usize,
    zoda_vss_n: usize,
}

async fn handle_market_listings(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<MarketListResponse>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let vcfg = g.marketplace.vss_config();
    Ok(Json(MarketListResponse {
        listings: g.marketplace.list_public(),
        orders: g.marketplace.list_orders(),
        vendors: g.marketplace.list_vendors(),
        subcourts: g.marketplace.list_subcourts(),
        jurors: g.marketplace.list_jurors(),
        guilds: g.marketplace.list_guilds(),
        governance_config: g.marketplace.governance_config(),
        float_metrics: g.marketplace.float_metrics(),
        zoda_vss_k: vcfg.k,
        zoda_vss_n: vcfg.n,
    }))
}

async fn handle_market_guilds(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    Ok(Json(serde_json::json!({
        "guilds": g.marketplace.list_guilds(),
        "governance_config": g.marketplace.governance_config(),
        "float_metrics": g.marketplace.float_metrics(),
    })))
}

async fn handle_market_guild_register(
    State(st): State<PqHttpState>,
    Json(mut req): Json<RegisterGuildParams>,
) -> std::result::Result<Json<SyndicateGuild>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if req.syndicate_token_id.is_none() {
        req.syndicate_token_id = g
            .launchpad
            .tokens
            .values()
            .find(|t| t.symbol.eq_ignore_ascii_case(req.syndicate_symbol.trim()))
            .map(|t| t.token_id.clone());
    }
    let guild = g
        .marketplace
        .register_guild(req, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "guild",
        &guild.syndicate_symbol,
        "UM",
        format!(
            "Registered Collective Guild '{}' (${} · {} members · {:.0} UM bonded)",
            guild.guild_name,
            guild.syndicate_symbol,
            guild.members.len(),
            (guild.vendor_bond_um_micro + guild.juror_stake_um_micro) as f64 / 1_000_000.0
        ),
        guild.syndicate_token_id.clone(),
    );
    Ok(Json(guild))
}

async fn handle_pq_escrows(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let active: Vec<serde_json::Value> = g
        .pool
        .active_escrows
        .values()
        .map(|e| {
            serde_json::json!({
                "escrow_id": hex::encode(e.escrow_id),
                "asset_id": hex::encode(e.asset_id),
                "amount": e.amount,
                "party_a_pk": hex::encode(e.party_a_pk),
                "party_b_pk": hex::encode(e.party_b_pk),
                "program_id": hex::encode(e.program_id),
                "initial_state_hash": hex::encode(e.initial_state_hash),
                "deadline_height": e.deadline_height,
                "escrow_nft_id": hex::encode(e.escrow_nft_id),
                "zkvm_verdict_verified": g.pool.verified_zkvm_verdicts.contains_key(&e.escrow_id),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "active_escrows": active,
        "settled_escrow_count": g.pool.settled_escrows.len(),
        "verified_zkvm_verdicts": g.pool.verified_zkvm_verdicts.len(),
    })))
}

async fn handle_market_gov_config(
    State(st): State<PqHttpState>,
    Json(req): Json<EscrowGovernanceConfig>,
) -> std::result::Result<Json<EscrowGovernanceConfig>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let updated = g
        .marketplace
        .update_governance_config(req)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(updated))
}

async fn handle_market_court(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let active_disputes: Vec<MarketOrder> = g
        .marketplace
        .list_orders()
        .into_iter()
        .filter(|o| o.dispute.is_some())
        .collect();
    Ok(Json(serde_json::json!({
        "subcourts": g.marketplace.list_subcourts(),
        "jurors": g.marketplace.list_jurors(),
        "active_disputes": active_disputes,
        "fee_schedule": {
            "p2p_cooperative_bps": SETTLEMENT_FEE_BPS,
            "deterministic_auto_bps": 0,
            "rounds": [
                { "round": 1, "name": "Fast Panel", "jurors": R1_JURORS, "fee_bps": R1_FEE_BPS, "min_um": 5 },
                { "round": 2, "name": "Appeals Panel", "jurors": R2_JURORS, "fee_bps": R2_FEE_BPS, "min_um": 25 },
                { "round": 3, "name": "Grand Jury (Final)", "jurors": R3_JURORS, "fee_bps": R3_FEE_BPS, "min_um": 100 }
            ],
            "juror_share_bps": 7000,
            "burn_share_bps": 3000,
            "appeal_multipliers": { "winner": 1, "loser": 2 }
        }
    })))
}

async fn handle_market_juror_register(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketJurorRegisterRequest>,
) -> std::result::Result<Json<JurorProfile>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let jp = g
        .marketplace
        .register_juror(
            req.handle,
            req.subcourts,
            req.stake_um_micro,
            req.is_validator_desk,
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(jp))
}

async fn handle_market_propose_split(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketProposeSplitRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .propose_p2p_split(
            &req.order_id,
            req.proposer.unwrap_or_else(|| "buyer".to_string()),
            req.buyer_bps,
            req.note.unwrap_or_default(),
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_accept_split(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketAcceptSplitRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .accept_p2p_split(
            &req.order_id,
            req.acceptor.unwrap_or_else(|| "seller".to_string()),
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "market",
        &ord.nft_asset_id,
        &ord.quote_asset,
        format!(
            "P2P mutual split {} ({}% buyer / {}% seller · 0% fee)",
            ord.order_id,
            ord.buyer_payout_bps.unwrap_or(0) / 100,
            (10_000 - ord.buyer_payout_bps.unwrap_or(0)) / 100
        ),
        ord.syndicate_token_id.clone(),
    );
    Ok(Json(ord))
}

async fn handle_market_auto_settle(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketOrderIdRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .auto_settle_expired(&req.order_id, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_evidence(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketEvidenceRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .submit_evidence(
            &req.order_id,
            req.submitter.unwrap_or_else(|| "party".to_string()),
            req.summary,
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_escalate(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketOrderIdRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .escalate_to_court(&req.order_id, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "court",
        &ord.nft_asset_id,
        "UM",
        format!(
            "Escalated {} -> R1 Fast Panel ({} subcourt · 3% fee)",
            ord.order_id, ord.subcourt_id
        ),
        None,
    );
    Ok(Json(ord))
}

async fn handle_market_juror_commit(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketJurorCommitRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .juror_commit_vote(&req.order_id, &req.juror_id, req.commit_hash)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_juror_reveal(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketJurorRevealRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .juror_reveal_vote(
            &req.order_id,
            &req.juror_id,
            req.ruling_code,
            req.salt,
            req.justification.unwrap_or_default(),
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_court_tally(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketOrderIdRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .tally_court_round(&req.order_id, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_appeal_fund(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketAppealFundRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .fund_appeal(
            &req.order_id,
            &req.side,
            req.funder.unwrap_or_else(|| "crowdfunder".to_string()),
            req.amount_um_micro,
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(ord))
}

async fn handle_market_court_finalize(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketOrderIdRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let ord = g
        .marketplace
        .finalize_verdict(&req.order_id, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "court",
        &ord.nft_asset_id,
        "UM",
        format!(
            "Court finalized {} -> {} ({:.2} UM fee, {:.2} UM burned)",
            ord.order_id,
            ord.status.as_str(),
            ord.court_fee_um_micro as f64 / 1_000_000.0,
            ord.fee_burned_um_micro as f64 / 1_000_000.0
        ),
        None,
    );
    Ok(Json(ord))
}

async fn handle_market_vendors(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<Vec<VendorProfile>>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    Ok(Json(g.marketplace.list_vendors()))
}

fn persist_marketplace(g: &PqBridgeState) {
    if let Ok(bytes) = postcard::to_allocvec(&g.marketplace) {
        if let Err(e) = atomic_write_fsync(&g.market_state_path, &bytes) {
            tracing::warn!(error = %e, "failed to persist marketplace state");
        }
    }
}

async fn handle_market_review(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketReviewRequest>,
) -> std::result::Result<Json<VendorProfile>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let vp = g
        .marketplace
        .submit_review(
            &req.order_id,
            &req.review_token,
            req.stars,
            req.comment.unwrap_or_default(),
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    Ok(Json(vp))
}

async fn handle_market_create(
    State(st): State<PqHttpState>,
    Json(req): Json<CreateListingParams>,
) -> std::result::Result<Json<EncryptedListing>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let listing = g
        .marketplace
        .create_listing(req, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "market",
        &listing.nft_asset_id,
        &listing.quote_asset,
        format!(
            "Listed '{}' ({:.2} {} · {}/{} shares)",
            listing.title,
            listing.price_micro as f64 / 1_000_000.0,
            listing.quote_asset,
            listing.vss_threshold_k,
            listing.vss_total_n
        ),
        None,
    );
    Ok(Json(listing))
}

fn canonical_market_denom(symbol: &str) -> &str {
    match symbol.trim() {
        "UM" | "um" | "upenumbra" => "upenumbra",
        other => other,
    }
}

fn decode_hex_32(s: &str) -> std::result::Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid 32-byte hex: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

async fn handle_market_buy(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketBuyRequest>,
) -> std::result::Result<Json<BuyListingReceipt>, (StatusCode, String)> {
    let escrow_hex = req.escrow_id_hex.as_deref().map(str::trim).unwrap_or("");
    if escrow_hex.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Purchase must be funded by a real on-chain shielded EscrowOpen PqTransaction via Zafu."
                .to_string(),
        ));
    }
    let escrow_id = decode_hex_32(escrow_hex).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;

    if g.linked_escrows.contains(&escrow_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            "On-chain escrow_id is already linked to an existing marketplace order.".to_string(),
        ));
    }
    let listing = g
        .marketplace
        .list_public()
        .into_iter()
        .find(|l| l.listing_id == req.listing_id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Listing not found".to_string()))?;
    let expected_asset = asset_id_from_denom(canonical_market_denom(&listing.quote_asset));
    let onchain = g.pool.active_escrows.get(&escrow_id).cloned().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "On-chain shielded escrow not found in active_escrows; submit EscrowOpen PqTransaction first."
                .to_string(),
        )
    })?;
    if onchain.asset_id != expected_asset {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Escrow asset mismatch: listing requires {} ({}), escrow locked a different asset.",
                listing.quote_asset,
                canonical_market_denom(&listing.quote_asset)
            ),
        ));
    }
    if onchain.amount < listing.price_micro {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Escrow underfunded: locked {} base units, listing requires {}.",
                onchain.amount, listing.price_micro
            ),
        ));
    }

    let buyer_label = req
        .buyer_label
        .or_else(|| {
            req.buyer_pq_addr
                .as_deref()
                .map(|a| a.chars().take(18).collect::<String>())
        })
        .unwrap_or_else(|| "shielded-buyer".to_string());
    let receipt = g
        .marketplace
        .buy_listing(&req.listing_id, buyer_label, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.order_escrows
        .insert(receipt.order.order_id.clone(), escrow_id);
    g.linked_escrows.insert(escrow_id);
    persist_marketplace(&g);
    let total_n = g.marketplace.vss_config().n;
    push_tape(
        &mut g,
        "market",
        &receipt.order.nft_asset_id,
        &receipt.order.quote_asset,
        format!(
            "Shielded escrow {} locked on-chain -> order {} ({}/{} shares) '{}'",
            hex::encode(&escrow_id[..6]),
            receipt.order.order_id,
            receipt.order.vss_shards_released,
            total_n,
            receipt.order.listing_title
        ),
        None,
    );
    Ok(Json(receipt))
}

async fn handle_market_confirm(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketConfirmRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if let Some(escrow_id) = g.order_escrows.get(&req.order_id).copied() {
        if !g.pool.settled_escrows.contains(&escrow_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "On-chain escrow {} is not settled yet; submit EscrowRelease PqTransaction via Zafu first.",
                    hex::encode(&escrow_id[..8])
                ),
            ));
        }
    } else if let Some(ref hex_str) = req.escrow_id_hex {
        if !hex_str.trim().is_empty() {
            let escrow_id = decode_hex_32(hex_str).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            if !g.pool.settled_escrows.contains(&escrow_id) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Provided on-chain escrow_id is not settled yet.".to_string(),
                ));
            }
        }
    }
    let order = g
        .marketplace
        .confirm_delivery(&req.order_id, now_unix_ms())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    // If this storefront listing belongs to a Syndicate, route 99% net proceeds straight into
    // that Syndicate's Permanent Keyless Treasury!
    if let Some(ref tid) = order.syndicate_token_id {
        let net_in_order_asset = order
            .price_micro
            .saturating_sub(order.price_micro.saturating_mul(SETTLEMENT_FEE_BPS) / 10_000);
        if let Some(target_quote) = g
            .launchpad
            .tokens
            .get(tid)
            .map(|t| t.quote_asset.clone())
        {
            let net_quote = swap_asset_to_quote(net_in_order_asset, &order.quote_asset, &target_quote);
            if let Some((sym, quote)) = g.launchpad.credit_storefront_revenue(tid, net_quote) {
                push_tape(
                    &mut g,
                    "revenue",
                    &sym,
                    &quote,
                    format!(
                        "Storefront sale '{}' -> +{:.2} {} to ${} keyless treasury",
                        order.listing_title,
                        net_quote as f64 / 1_000_000.0,
                        quote,
                        sym
                    ),
                    Some(tid.clone()),
                );
            }
        }
    }
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "market",
        &order.nft_asset_id,
        &order.quote_asset,
        format!("Escrow released {} -> {}", order.order_id, order.seller_label),
        order.syndicate_token_id.clone(),
    );
    Ok(Json(order))
}

async fn handle_perps_markets(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<PerpSnapshot>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.perps.snapshot()))
}

async fn handle_perps_open(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PerpOpenRequest>,
) -> std::result::Result<Json<PerpSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental perps disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let (pos, syndicate_fee) = g
        .perps
        .open_position(
            &req.market_id,
            req.is_long,
            req.margin_micro,
            req.leverage_x,
            height,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some((ref tid, fee_share)) = syndicate_fee {
        if fee_share > 0 {
            let _ = g.launchpad.credit_storefront_revenue(tid, fee_share);
        }
    }
    let side = if pos.is_long { "LONG" } else { "SHORT" };
    push_tape(
        &mut g,
        "perp",
        &pos.market_id,
        "USDC",
        format!(
            "Opened {:.1}x {} #{} ({:.2} margin · settled in {:.1}ms)",
            pos.leverage_x,
            side,
            pos.id,
            pos.margin_micro as f64 / 1_000_000.0,
            pos.prove_ms
        ),
        syndicate_fee.map(|(tid, _)| tid),
    );
    Ok(Json(g.perps.snapshot()))
}

async fn handle_perps_margin(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PerpAddMarginRequest>,
) -> std::result::Result<Json<PerpSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let pos = g
        .perps
        .add_margin(req.position_id, req.added_margin_micro)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    push_tape(
        &mut g,
        "perp",
        &pos.market_id,
        "USDC",
        format!(
            "Added +{:.2} isolated margin to #{} · updated ({:.1}ms)",
            req.added_margin_micro as f64 / 1_000_000.0,
            pos.id,
            pos.prove_ms
        ),
        None,
    );
    Ok(Json(g.perps.snapshot()))
}

async fn handle_perps_close(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PerpCloseRequest>,
) -> std::result::Result<Json<PerpSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental endpoint disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let pos = g
        .perps
        .close_position(req.position_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    push_tape(
        &mut g,
        "perp",
        &pos.market_id,
        "USDC",
        format!(
            "Closed perp #{} ({}) PnL {:+.2} USDC · payout {:.2}",
            pos.id,
            pos.status,
            pos.realized_pnl_micro as f64 / 1_000_000.0,
            pos.payout_micro as f64 / 1_000_000.0
        ),
        None,
    );
    Ok(Json(g.perps.snapshot()))
}

async fn handle_perps_mark(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PerpMarkUpdateRequest>,
) -> std::result::Result<Json<PerpSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental perps disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let liqs = g
        .perps
        .update_mark_and_sweep(&req.market_id, req.mark_price_micro)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if !liqs.is_empty() {
        push_tape(
            &mut g,
            "perp",
            &req.market_id,
            "USDC",
            format!("Auto-liquidated {} anonymous bucket(s) at mark {:.5}", liqs.len(), req.mark_price_micro as f64 / 1_000_000.0),
            None,
        );
    }
    Ok(Json(g.perps.snapshot()))
}

#[derive(serde::Deserialize)]
struct MarginOfferRequest {
    market_id: String,
    #[serde(default)]
    lender_label: String,
    lend_asset: String,
    amount_micro: u64,
    min_apr_bps: u32,
    max_leverage_x: f64,
    #[serde(default)]
    term_days: u32,
    #[serde(default)]
    offer_id_hex: Option<String>,
}

#[derive(serde::Deserialize)]
struct MarginCancelOfferRequest {
    offer_id: u64,
    #[serde(default)]
    offer_id_hex: Option<String>,
}

#[derive(serde::Deserialize)]
struct MarginOpenRequest {
    market_id: String,
    is_long: bool,
    margin_micro: u64,
    leverage_x: f64,
    #[serde(default = "default_max_apr_bps")]
    max_apr_bps: u32,
    #[serde(default)]
    owner_label: String,
    #[serde(default)]
    position_id_hex: Option<String>,
    #[serde(default)]
    r1cs_vault_cm: Option<String>,
    #[serde(default)]
    terms_hash: Option<String>,
    #[serde(default)]
    encrypted_terms_hex: Option<String>,
    #[serde(default)]
    r_vault_hex: Option<String>,
    #[serde(default)]
    window_blocks: Option<u32>,
}

fn default_max_apr_bps() -> u32 {
    2_500 // 25% APR cap default
}

#[derive(serde::Deserialize)]
struct MarginAddCollateralRequest {
    position_id: u64,
    added_quote_micro: u64,
    #[serde(default)]
    r_vault_hex: Option<String>,
    #[serde(default)]
    window_blocks: Option<u32>,
}

#[derive(serde::Deserialize)]
struct MarginCloseRequest {
    position_id: u64,
    #[serde(default)]
    position_id_hex: Option<String>,
}

#[derive(serde::Deserialize)]
struct MarginChallengeRequest {
    position_id: u64,
    #[serde(default)]
    challenger_label: Option<String>,
    #[serde(default)]
    lender_offer_id: Option<u64>,
    #[serde(default)]
    window_blocks: Option<u64>,
}

#[derive(serde::Deserialize)]
struct MarginRespondRequest {
    position_id: u64,
    #[serde(default)]
    r1cs_proof_hex: Option<String>,
}

#[derive(serde::Deserialize, Default)]
struct MarginSweepRequest {
    #[serde(default)]
    market_id: Option<String>,
}

#[derive(serde::Deserialize)]
struct MarginAuctionBidRequest {
    position_id: u64,
    #[serde(default)]
    keeper_label: Option<String>,
    repay_debt_micro: u64,
}

/// Sync direct spot DEX clearing prices into both `LendingMarginEngine` and
/// `ShieldedPerpEngine`, sweep breached liquidation levels AND expired ZK margin-call
/// challenges, and release lenders' on-chain `PqPool` principal for liquidated vaults.
/// Returns the number of on-chain `PqPool` margin positions liquidated.
fn sync_spot_execs_to_margin_and_perps(
    bg: &mut PqBridgeState,
    execs: &[DexExecutionRecord],
    height: u64,
) -> usize {
    let usdc_hex = REGISTRY
        .parse_denom(NOBLE_USDC_DENOM)
        .map(|m| hex::encode(m.id().to_bytes()));
    let mut base_hex_map: HashMap<String, (&'static str, i32)> = HashMap::new();
    for &(denom, sym, dec) in &[
        ("upenumbra", "UM", 6i32),
        ("BNB.test", "BNB.test", 6),
        ("ETH.sep", "ETH.sep", 6),
        ("BTC.test", "BTC.test", 8),
        ("INJ.test", "INJ.test", 6),
        ("PAS", "PAS", 6),
        ("TAZ", "TAZ", 8),
    ] {
        if let Some(m) = REGISTRY.parse_denom(denom) {
            base_hex_map.insert(hex::encode(m.id().to_bytes()), (sym, dec));
        }
    }

    let mut updated_markets: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    if let Some(ref usdc) = usdc_hex {
        for exec in execs {
            if !exec.direct || !exec.price_float.is_finite() || exec.price_float <= 0.0 {
                continue;
            }
            let (base_sym, base_dec, raw_quote_per_base, quote_vol_micro) = if exec.asset_end_hex == *usdc {
                if let Some(&(sym, dec)) = base_hex_map.get(&exec.asset_start_hex) {
                    (sym, dec, exec.price_float, exec.output.parse::<u64>().unwrap_or(1))
                } else {
                    continue;
                }
            } else if exec.asset_start_hex == *usdc {
                if let Some(&(sym, dec)) = base_hex_map.get(&exec.asset_end_hex) {
                    (sym, dec, 1.0 / exec.price_float, exec.input.parse::<u64>().unwrap_or(1))
                } else {
                    continue;
                }
            } else {
                continue;
            };
            let display_price = raw_quote_per_base * 10f64.powi(base_dec - 6);
            if !display_price.is_finite() || display_price <= 1e-6 || display_price > 1_000_000.0 {
                continue;
            }
            let mark_micro = (display_price * 1_000_000.0).round().max(1.0) as u64;
            let entry = updated_markets
                .entry(format!("{base_sym}-USDC"))
                .or_insert((mark_micro, 0));
            entry.0 = mark_micro;
            entry.1 = entry.1.saturating_add(quote_vol_micro.max(1));
        }
    }

    let liquidated_onchain = 0usize;
    let mut markets_to_sweep: std::collections::BTreeSet<String> =
        updated_markets.keys().cloned().collect();
    // Always sweep markets with an active margin-call challenge OR active Dutch auction!
    for pos in &bg.margin.positions {
        if (pos.status == "open" && pos.active_challenge.is_some()) || pos.status == "auction" {
            markets_to_sweep.insert(pos.market_id.clone());
        }
    }

    for (market_id, &(mark_micro, quote_vol_micro)) in &updated_markets {
        bg.margin
            .update_spot_execution_at_height(market_id, mark_micro, quote_vol_micro, height);
        let twap_micro = bg
            .margin
            .markets
            .get(market_id)
            .map(|m| m.mark_price_micro)
            .unwrap_or(mark_micro);
        if let Ok(perp_liqs) = bg.perps.update_mark_and_sweep(market_id, twap_micro) {
            if !perp_liqs.is_empty() {
                push_tape(
                    bg,
                    "perp",
                    market_id,
                    "USDC",
                    format!(
                        "Auto-liquidated {} anonymous perp bucket(s) @ twap=${:.4}",
                        perp_liqs.len(),
                        twap_micro as f64 / 1_000_000.0
                    ),
                    None,
                );
            }
        }
    }

    for market_id in markets_to_sweep {
        let liqs = bg.margin.sweep_liquidations(&market_id, height);
        for pos in liqs {
            // Never mutate consensus `bg.pool` post-commit from local unpersisted links.
            let _ = liquidated_onchain;
            let mark = bg
                .margin
                .markets
                .get(&pos.market_id)
                .map(|m| m.mark_price_micro)
                .unwrap_or(0);
            push_tape(
                bg,
                "liquidation",
                &pos.market_id,
                &pos.debt_asset,
                format!(
                    "AUTO-LIQUIDATED {:.1}x {} #{} ({}) @ mark=${:.4} (liq=${:.4}) · lenders repaid",
                    pos.leverage_x,
                    if pos.is_long { "LONG" } else { "SHORT" },
                    pos.id,
                    pos.owner_label,
                    mark as f64 / 1_000_000.0,
                    pos.liq_price_micro as f64 / 1_000_000.0,
                ),
                None,
            );
        }
    }
    liquidated_onchain
}

#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct TournamentVoteRequest {
    #[serde(default)]
    voter_label: String,
    asset_symbol: String,
    voting_power: u64,
    #[serde(default)]
    note_commitment_tag: String,
}

#[derive(serde::Deserialize)]
struct TournamentRecordLpRequest {
    lp_label: String,
    asset_symbol: String,
    #[serde(default)]
    is_validator: bool,
    volume_micro: u64,
    fees_micro: u64,
    #[serde(default)]
    depth_delta_micro: u64,
}

async fn handle_margin_markets(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<MarginSnapshot>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.margin.snapshot()))
}

async fn handle_pq_solvency(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let offer_id_by_hash: BTreeMap<[u8; 32], u64> = g
        .margin_offer_links
        .iter()
        .map(|(&k, &v)| (v, k))
        .collect();
    let pos_id_by_hash: BTreeMap<[u8; 32], u64> = g
        .margin_pos_links
        .iter()
        .map(|(&k, &v)| (v, k))
        .collect();
    let loan_offers: Vec<serde_json::Value> = g
        .pool
        .active_loan_offers
        .values()
        .map(|o| {
            serde_json::json!({
                "offer_id_hex": hex::encode(o.offer_id),
                "margin_offer_id": offer_id_by_hash.get(&o.offer_id).copied(),
                "asset_id": hex::encode(o.asset_id),
                "principal_locked": o.principal_locked,
                "principal_borrowed": o.principal_borrowed,
                "available": o.available(),
                "apr_bps": o.apr_bps,
                "max_leverage_bps": o.max_leverage_bps,
            })
        })
        .collect();
    let margin_positions: Vec<serde_json::Value> = g
        .pool
        .active_margin_positions
        .values()
        .map(|p| {
            serde_json::json!({
                "position_id_hex": hex::encode(p.position_id),
                "margin_position_id": pos_id_by_hash.get(&p.position_id).copied(),
                "offer_id_hex": hex::encode(p.offer_id),
                "collateral_amount": p.collateral_amount,
                "borrow_amount": p.borrow_amount,
            })
        })
        .collect();
    let treasuries: Vec<serde_json::Value> = g
        .pool
        .syndicate_treasuries
        .iter()
        .map(|((tid_h, asset_id), &bal)| {
            serde_json::json!({
                "token_id_hash": hex::encode(tid_h),
                "quote_asset_id": hex::encode(asset_id),
                "treasury_balance": bal,
                "shares_minted": g.pool.syndicate_shares_minted.get(tid_h).copied().unwrap_or(0),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "height": g.height,
        "note_count": g.pool.state_tree.len(),
        "active_escrows": g.pool.active_escrows.len(),
        "settled_escrows": g.pool.settled_escrows.len(),
        "verified_zkvm_verdicts": g.pool.verified_zkvm_verdicts.len(),
        "active_loan_offers": loan_offers,
        "active_margin_positions": margin_positions,
        "syndicate_treasuries": treasuries,
    })))
}

async fn handle_margin_post_offer(
    State(st): State<PqHttpState>,
    Json(req): Json<MarginOfferRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    let offer_hex = req.offer_id_hex.as_deref().map(str::trim).unwrap_or("");
    if offer_hex.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Lending offer must be funded by a real on-chain LoanOfferOpen PqTransaction via Zafu."
                .to_string(),
        ));
    }
    let onchain_offer_id = decode_hex_32(offer_hex).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if g.linked_loan_offers.contains(&onchain_offer_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            "On-chain offer_id_hex is already linked to an active lending offer.".to_string(),
        ));
    }
    let expected_asset = asset_id_from_denom(canonical_market_denom(&req.lend_asset));
    let onchain = g
        .pool
        .active_loan_offers
        .get(&onchain_offer_id)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "On-chain loan offer not found in active_loan_offers; submit LoanOfferOpen PqTransaction first."
                    .to_string(),
            )
        })?;
    if onchain.asset_id != expected_asset || onchain.principal_locked < req.amount_micro {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "On-chain LoanOfferOpen mismatch: locked {} units, requested {}.",
                onchain.principal_locked, req.amount_micro
            ),
        ));
    }

    let height = g.height;
    let offer = g
        .margin
        .post_offer(
            &req.market_id,
            req.lender_label,
            req.lend_asset,
            req.amount_micro,
            req.min_apr_bps,
            req.max_leverage_x,
            req.term_days,
            height,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    g.margin_offer_links.insert(offer.offer_id, onchain_offer_id);
    g.linked_loan_offers.insert(onchain_offer_id);
    push_tape(
        &mut g,
        "lending",
        &offer.market_id,
        &offer.lend_asset,
        format!(
            "Shielded LoanOffer {} · @{} locked {:.2} {} at {:.2}% APR (max {:.1}x)",
            hex::encode(&onchain_offer_id[..6]),
            offer.lender_label,
            offer.available_micro as f64 / 1_000_000.0,
            offer.lend_asset,
            offer.min_apr_bps as f64 / 100.0,
            offer.max_leverage_x,
        ),
        None,
    );
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_cancel_offer(
    State(st): State<PqHttpState>,
    Json(req): Json<MarginCancelOfferRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if let Some(onchain_id) = g.margin_offer_links.get(&req.offer_id).copied() {
        if !g.pool.cancelled_loan_offers.contains(&onchain_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "On-chain loan offer {} must be cancelled via LoanOfferCancel PqTransaction in Zafu first.",
                    hex::encode(&onchain_id[..8])
                ),
            ));
        }
    } else if let Some(ref h) = req.offer_id_hex {
        if !h.trim().is_empty() {
            let parsed = decode_hex_32(h).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            if !g.pool.cancelled_loan_offers.contains(&parsed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Provided on-chain offer_id_hex is not cancelled yet.".to_string(),
                ));
            }
        }
    }
    let _ = g
        .margin
        .cancel_offer(req.offer_id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_open(
    State(st): State<PqHttpState>,
    Json(req): Json<MarginOpenRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    let pos_hex = req.position_id_hex.as_deref().map(str::trim).unwrap_or("");
    if pos_hex.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Margin position must be backed by a real on-chain MarginPositionOpen PqTransaction via Zafu."
                .to_string(),
        ));
    }
    let onchain_pos_id = decode_hex_32(pos_hex).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if g.linked_margin_positions.contains(&onchain_pos_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            "On-chain position_id_hex is already linked to a margin position.".to_string(),
        ));
    }
    let onchain = g
        .pool
        .active_margin_positions
        .get(&onchain_pos_id)
        .cloned()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "On-chain margin position not found in active_margin_positions; submit MarginPositionOpen PqTransaction first."
                    .to_string(),
            )
        })?;
    let Some(mkt_spec) = g.margin.markets.get(req.market_id.trim()) else {
        return Err((StatusCode::BAD_REQUEST, format!("unknown market '{}'", req.market_id)));
    };
    let mark_u128 = mkt_spec.mark_price_micro.max(1) as u128;
    // Validate base-vs-quote units against mark_price_micro:
    // - Long collateral is base, Short collateral is quote.
    let min_col_required: u64 = if req.is_long {
        ((req.margin_micro as u128).saturating_mul(1_000_000) / mark_u128)
            .min(u64::MAX as u128) as u64
    } else {
        req.margin_micro
    };
    if onchain.collateral_amount < min_col_required {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "On-chain collateral underfunded: locked {}, required >= {min_col_required}.",
                onchain.collateral_amount
            ),
        ));
    }
    let (exp_col_asset, exp_debt_asset) = if req.is_long {
        (mkt_spec.base_symbol.as_str(), mkt_spec.quote_symbol.as_str())
    } else {
        (mkt_spec.quote_symbol.as_str(), mkt_spec.base_symbol.as_str())
    };
    let exp_col_id = asset_id_from_denom(exp_col_asset);
    let exp_debt_id = asset_id_from_denom(exp_debt_asset);
    let exp_col_alt = if exp_col_asset == "UM" { asset_id_from_denom("upenumbra") } else { exp_col_id };
    let exp_debt_alt = if exp_debt_asset == "UM" { asset_id_from_denom("upenumbra") } else { exp_debt_id };
    if onchain.collateral_asset_id != exp_col_id && onchain.collateral_asset_id != exp_col_alt {
        return Err((
            StatusCode::BAD_REQUEST,
            "On-chain collateral_asset_id does not match market collateral asset.".to_string(),
        ));
    }
    if onchain.borrow_asset_id != exp_debt_id && onchain.borrow_asset_id != exp_debt_alt {
        return Err((
            StatusCode::BAD_REQUEST,
            "On-chain borrow_asset_id does not match market debt asset.".to_string(),
        ));
    }
    if !g.pool.active_loan_offers.contains_key(&onchain.offer_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            "On-chain offer_id is not present in active_loan_offers.".to_string(),
        ));
    }
    // Long borrows quote; Short borrows base.
    let debt_quote_est = ((req.margin_micro as f64) * (req.leverage_x - 1.0).max(0.0)).floor() as u128;
    let debt_needed_est: u64 = if req.is_long {
        debt_quote_est.min(u64::MAX as u128) as u64
    } else {
        (debt_quote_est.saturating_mul(1_000_000) / mark_u128).min(u64::MAX as u128) as u64
    };
    if onchain.borrow_amount < debt_needed_est {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "On-chain borrow_amount underfunded: borrowed {}, requested ~{debt_needed_est}.",
                onchain.borrow_amount
            ),
        ));
    }
    // Pre-validate encrypted_terms_hex BEFORE committing open_margin so invalid hex can never
    // leave a half-linked position and burn onchain_pos_id.
    if let Some(enc_terms) = req.encrypted_terms_hex.as_deref() {
        let trimmed = enc_terms.trim();
        if !trimmed.is_empty() {
            let bytes = hex::decode(trimmed)
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid encrypted_terms_hex".to_string()))?;
            if bytes.len() > 8_192
                || !bytes.starts_with(&penumbra_pq_pool::memo::MLKEM768_DIVERSIFIED_ENVELOPE_MAGIC)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "encrypted_terms_hex must be <= 8192 bytes and start with P2K2 magic".to_string(),
                ));
            }
        }
    }

    let has_r1cs_req =
        req.r1cs_vault_cm.is_some() || req.terms_hash.is_some() || req.r_vault_hex.is_some();
    let caller_cm_present = req
        .r1cs_vault_cm
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let parsed_r_vault: Option<[u8; 32]> = if let Some(rv_hex) = req
        .r_vault_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let decoded = hex::decode(rv_hex)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid r_vault_hex".to_string()))?;
        let arr = <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| (StatusCode::BAD_REQUEST, "r_vault_hex must be 32 bytes".to_string()))?;
        Some(arr)
    } else {
        None
    };
    if caller_cm_present && parsed_r_vault.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "r_vault_hex is required to bind caller-supplied r1cs_vault_cm".to_string(),
        ));
    }

    let height = g.height;
    let (pos, syn_fee) = if has_r1cs_req {
        let mut r_vault = [0u8; 32];
        if let Some(rv) = parsed_r_vault {
            r_vault = rv;
        } else {
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut r_vault);
        }
        if req.window_blocks == Some(0) {
            return Err((
                StatusCode::BAD_REQUEST,
                "window_blocks must be within 1..=65535".to_string(),
            ));
        }
        let window_blocks = req.window_blocks.unwrap_or(24);
        if window_blocks > u16::MAX as u32 {
            return Err((
                StatusCode::BAD_REQUEST,
                "window_blocks must be within 1..=65535".to_string(),
            ));
        }
        let mut trial_margin = g.margin.clone();
        let (pos, syn_fee) = trial_margin
            .open_margin(
                &req.market_id,
                req.is_long,
                req.margin_micro,
                req.leverage_x,
                req.max_apr_bps,
                req.owner_label,
                height,
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        trial_margin
            .set_vault_r1cs_commitment_bound(
                pos.id,
                r_vault,
                window_blocks,
                req.r1cs_vault_cm.as_deref(),
                req.terms_hash.as_deref(),
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        g.margin = trial_margin;
        (pos, syn_fee)
    } else {
        g.margin
            .open_margin(
                &req.market_id,
                req.is_long,
                req.margin_micro,
                req.leverage_x,
                req.max_apr_bps,
                req.owner_label,
                height,
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    g.margin_pos_links.insert(pos.id, onchain_pos_id);
    g.linked_margin_positions.insert(onchain_pos_id);
    if let Some(enc_terms) = req.encrypted_terms_hex.as_deref() {
        let _ = g.margin.set_encrypted_terms(pos.id, enc_terms.to_string());
    }
    if let Some((ref tid, fee_share)) = syn_fee {
        if fee_share > 0 {
            let _ = g.launchpad.credit_storefront_revenue(tid, fee_share);
        }
    }
    let label = if pos.is_loop_stake {
        "LOOP-STAKE"
    } else if pos.is_long {
        "LONG"
    } else {
        "SHORT"
    };
    push_tape(
        &mut g,
        "margin",
        &pos.market_id,
        &pos.debt_asset,
        format!(
            "Shielded {:.1}x {} #{} [{}] ({:.2} collateral, {:.2}% APR, {} lender(s))",
            pos.leverage_x,
            label,
            pos.id,
            hex::encode(&onchain_pos_id[..6]),
            pos.margin_micro as f64 / 1_000_000.0,
            pos.blended_apr_bps as f64 / 100.0,
            pos.matched_loans.len(),
        ),
        syn_fee.map(|(tid, _)| tid),
    );
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_add_collateral(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<MarginAddCollateralRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "unbacked HTTP margin collateral endpoint disabled in replicated/mainnet mode".to_string(),
        ));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let parsed_r_vault: Option<[u8; 32]> = if let Some(rv_hex) = req
        .r_vault_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let decoded = hex::decode(rv_hex)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid r_vault_hex".to_string()))?;
        let arr = <[u8; 32]>::try_from(decoded.as_slice())
            .map_err(|_| (StatusCode::BAD_REQUEST, "r_vault_hex must be 32 bytes".to_string()))?;
        Some(arr)
    } else {
        None
    };
    if req.window_blocks == Some(0) || req.window_blocks.is_some_and(|w| w > u16::MAX as u32) {
        return Err((
            StatusCode::BAD_REQUEST,
            "window_blocks must be within 1..=65535".to_string(),
        ));
    }
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let mut trial = g.margin.clone();
    let _ = trial
        .add_collateral(req.position_id, req.added_quote_micro)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some(rv) = parsed_r_vault {
        trial
            .set_vault_r1cs_commitment_bound(
                req.position_id,
                rv,
                req.window_blocks.unwrap_or(24),
                None,
                None,
            )
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    }
    g.margin = trial;
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_close(
    State(st): State<PqHttpState>,
    Json(req): Json<MarginCloseRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    if let Some(onchain_id) = g.margin_pos_links.get(&req.position_id).copied() {
        if !g.pool.closed_margin_positions.contains(&onchain_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "On-chain margin position {} must be closed via MarginPositionClose PqTransaction in Zafu first.",
                    hex::encode(&onchain_id[..8])
                ),
            ));
        }
    } else if let Some(ref h) = req.position_id_hex {
        if !h.trim().is_empty() {
            let parsed = decode_hex_32(h).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
            if !g.pool.closed_margin_positions.contains(&parsed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Provided on-chain position_id_hex is not closed yet.".to_string(),
                ));
            }
        }
    }
    let height = g.height;
    let closed = g
        .margin
        .close_margin(req.position_id, height)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    push_tape(
        &mut g,
        "margin",
        &closed.market_id,
        &closed.debt_asset,
        format!(
            "Closed shielded vault #{} PnL {:+.2} · lenders repaid principal + interest",
            closed.id,
            closed.realized_pnl_micro as f64 / 1_000_000.0,
        ),
        None,
    );
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_challenge(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<MarginChallengeRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental margin challenge disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let challenger = req
        .challenger_label
        .unwrap_or_else(|| "lender".to_string());
    let window = req.window_blocks.unwrap_or(20);
    let pos = g
        .margin
        .challenge_position_as_lender(
            req.position_id,
            challenger.clone(),
            req.lender_offer_id,
            height,
            window,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Some(ref ch) = pos.active_challenge {
        push_tape(
            &mut g,
            "margin",
            &pos.market_id,
            &pos.debt_asset,
            format!(
                "Margin-call challenge #{} on vault #{} by @{} @ ${:.4} (deadline h={})",
                ch.challenge_id,
                pos.id,
                ch.challenger_label,
                ch.challenge_mark_price_micro as f64 / 1_000_000.0,
                ch.deadline_height,
            ),
            None,
        );
    }
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_respond(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<MarginRespondRequest>,
) -> std::result::Result<Json<MarginSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "experimental margin respond disabled in consensus mode".to_string(),
        ));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let proof_hex = req.r1cs_proof_hex.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "r1cs_proof_hex is required for vault solvency verification".to_string(),
        )
    })?;
    let raw = hex::decode(proof_hex.trim())
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid r1cs_proof_hex: {e}")))?;
    let proof: penumbra_pq_pool::r1cs_proof::R1csProof = postcard::from_bytes(&raw)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("decode R1csProof: {e:?}")))?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let pos = g
        .margin
        .respond_challenge_r1cs(req.position_id, &proof, height)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    push_tape(
        &mut g,
        "margin",
        &pos.market_id,
        &pos.debt_asset,
        format!(
            "Vault #{} verified {} solvency (verify={:.1}ms, 1-bit disclosure) at h={height}",
            pos.id,
            if req.r1cs_proof_hex.is_some() {
                "CLIENT-SIDE Ligerito R1CS"
            } else {
                "Ligerito HVZK"
            },
            pos.verify_ms,
        ),
        None,
    );
    Ok(Json(g.margin.snapshot()))
}

async fn handle_margin_auction_bid(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<MarginAuctionBidRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "unbacked HTTP margin auction bid endpoint disabled in replicated/mainnet mode".to_string(),
        ));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let keeper = req
        .keeper_label
        .unwrap_or_else(|| "keeper".to_string());
    let (fill, pos) = g
        .margin
        .bid_liquidation_auction(req.position_id, keeper, req.repay_debt_micro, height)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    if !st.mainnet_mode && !st.is_replicated_p2p {
        if let Some(onchain_id) = g.margin_pos_links.get(&pos.id).copied() {
            let _ = g
                .pool
                .settle_margin_auction_fill(&onchain_id, fill.repaid_debt_micro);
            if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
                persist_pq_pool_fsync(&g.pq_state_path, &bytes);
            }
        }
    }
    push_tape(
        &mut g,
        "auction",
        &pos.market_id,
        &pos.debt_asset,
        format!(
            "Dutch auction #{} vault #{} filled {:.2} by @{} (disc={:.1}%, {})",
            fill.auction_id,
            fill.position_id,
            fill.repaid_debt_micro as f64 / 1_000_000.0,
            fill.keeper_label,
            fill.discount_bps as f64 / 100.0,
            if fill.restored_open {
                "PARTIAL->RESTORED"
            } else {
                &fill.vault_status
            },
        ),
        None,
    );
    Ok(Json(serde_json::json!({
        "fill": fill,
        "snapshot": g.margin.snapshot(),
    })))
}

async fn handle_margin_sweep(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    req: Option<Json<MarginSweepRequest>>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((
            StatusCode::FORBIDDEN,
            "margin sweep is disabled in mainnet/replicated P2P mode".to_string(),
        ));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let target_market = req.and_then(|j| j.0.market_id).filter(|s| !s.trim().is_empty());
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let height = g.height;
    let market_ids: Vec<String> = if let Some(mid) = target_market {
        vec![mid]
    } else {
        g.margin.markets.keys().cloned().collect()
    };
    let mut liquidated = Vec::new();
    let mut onchain_mutated = false;
    for mid in market_ids {
        let liqs = g.margin.sweep_liquidations(&mid, height);
        for pos in liqs {
            if let Some(onchain_id) = g.margin_pos_links.get(&pos.id).copied() {
                if g.pool.liquidate_margin_position(&onchain_id).is_some() {
                    onchain_mutated = true;
                }
            }
            let mark = g
                .margin
                .markets
                .get(&pos.market_id)
                .map(|m| m.mark_price_micro)
                .unwrap_or(0);
            push_tape(
                &mut g,
                "liquidation",
                &pos.market_id,
                &pos.debt_asset,
                format!(
                    "SWEEP-LIQUIDATED {:.1}x {} #{} ({}) @ mark=${:.4} (liq=${:.4}) · lenders repaid",
                    pos.leverage_x,
                    if pos.is_long { "LONG" } else { "SHORT" },
                    pos.id,
                    pos.owner_label,
                    mark as f64 / 1_000_000.0,
                    pos.liq_price_micro as f64 / 1_000_000.0,
                ),
                None,
            );
            liquidated.push(pos);
        }
    }
    if onchain_mutated {
        if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
            persist_pq_pool_fsync(&g.pq_state_path, &bytes);
        }
    }
    Ok(Json(serde_json::json!({
        "liquidated": liquidated,
        "snapshot": g.margin.snapshot(),
    })))
}

async fn handle_tournament_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<LqtSnapshot>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.tournament.snapshot(&g.margin)))
}

async fn handle_tournament_vote(
    State(_st): State<PqHttpState>,
    Json(_req): Json<TournamentVoteRequest>,
) -> std::result::Result<Json<LqtSnapshot>, (StatusCode, String)> {
    Err((
        StatusCode::BAD_REQUEST,
        "LQT votes must be proved in zero-knowledge and submitted on-chain via Zafu (ExternalValueFlow::LqtVote PqTransaction)."
            .to_string(),
    ))
}

async fn handle_tournament_record_lp(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<TournamentRecordLpRequest>,
) -> std::result::Result<Json<LqtSnapshot>, (StatusCode, String)> {
    if st.mainnet_mode || st.is_replicated_p2p {
        return Err((StatusCode::FORBIDDEN, "experimental LP recording disabled in consensus mode".to_string()));
    }
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    g.tournament.record_lp_execution(
        &req.lp_label,
        &req.asset_symbol,
        req.is_validator,
        req.volume_micro,
        req.fees_micro,
        req.depth_delta_micro,
    );
    Ok(Json(g.tournament.snapshot(&g.margin)))
}

async fn handle_chat_messages(
    State(st): State<PqHttpState>,
    Query(q): Query<ChatQueryParams>,
) -> std::result::Result<Json<ChannelSnapshot>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(g.chat.view_channel(&q.token_id, q.viewer_bps, q.mute_below_bps)))
}

async fn handle_chat_send(
    State(st): State<PqHttpState>,
    Json(req): Json<ChatSendRequest>,
) -> std::result::Result<Json<ChannelSnapshot>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let _ = g
        .chat
        .send_message(
            &req.token_id,
            req.sender_label.unwrap_or_else(|| "member".to_string()),
            req.sender_bps,
            req.min_read_bps,
            req.body,
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(g.chat.view_channel(&req.token_id, req.sender_bps, 0)))
}

async fn handle_chat_verify(
    State(st): State<PqHttpState>,
    Json(req): Json<ChatVerifyRequest>,
) -> std::result::Result<Json<OwnershipTierProof>, (StatusCode, String)> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let total_supply = g
        .launchpad
        .tokens
        .get(&req.token_id)
        .map(|t| t.total_supply)
        .unwrap_or(1_000_000);
    let proof = g
        .chat
        .prove_ownership_tier(&req.token_id, req.held_shares, total_supply)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(proof))
}

async fn handle_market_dispute(
    State(st): State<PqHttpState>,
    Json(req): Json<MarketDisputeRequest>,
) -> std::result::Result<Json<MarketOrder>, (StatusCode, String)> {
    let mut g = st
        .bridge
        .lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
    let order = g
        .marketplace
        .open_dispute(
            &req.order_id,
            req.reason.unwrap_or_default(),
            req.evidence.unwrap_or_default(),
            now_unix_ms(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    persist_marketplace(&g);
    push_tape(
        &mut g,
        "market",
        &order.nft_asset_id,
        "UM",
        format!(
            "Dispute opened {} (24h P2P negotiation @ 0% fee before R1 court)",
            order.order_id,
        ),
        None,
    );
    Ok(Json(order))
}

#[derive(Debug, serde::Deserialize)]
struct FreezeLegacyRequest {
    frozen: bool,
}

#[derive(Debug, serde::Deserialize)]
struct IbcV1RelayRequest {
    messages: Vec<serde_json::Value>,
    #[serde(default)]
    pq_fee_tx_hex: Option<String>,
}

async fn handle_ibc_v1_status(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let latest_sh = g.tm_bridge.signed_header_dto(None);
    Ok(Json(serde_json::json!({
        "consensus": "simplex-bft-with-07-tendermint-cosign",
        "ibc_v1_in_pq_pool": true,
        "legacy_v1_frozen": g.pool.legacy_v1_frozen,
        "turnstile_breaker_tripped": g.pool.turnstile_breaker_tripped,
        "turnstile_window_bps": g.pool.turnstile_window_bps,
        "height": g.height,
        "epoch": g.pool.nullifiers.current_epoch,
        "validators_hash": hex::encode(g.tm_bridge.validators_hash().as_bytes()),
        "latest_signed_height": latest_sh.as_ref().map(|s| s.height),
        "latest_block_hash": latest_sh.as_ref().map(|s| s.block_hash.clone()),
        "latest_app_hash": latest_sh.as_ref().map(|s| s.app_hash.clone()),
        "outbound_packets_count": g.pool.pending_ibcv1_packets.len(),
        "received_packets_count": g.pool.ibcv1_received_packets.len(),
        "refunded_packets_count": g.pool.ibcv1_refunded_packets.len(),
        "relayed_messages_count": g.ibc_relayed_msgs,
        "channels": [
            { "channel_id": "channel-0", "counterparty": "osmosis-1", "client_type": "07-tendermint" },
            { "channel_id": "channel-2", "counterparty": "noble-1", "client_type": "07-tendermint" },
            { "channel_id": "channel-4", "counterparty": "celestia", "client_type": "07-tendermint" },
            { "channel_id": "channel-6", "counterparty": "hydration", "client_type": "08-wasm-simplex" }
        ]
    })))
}

async fn handle_ibc_v1_reset_breaker(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let (snapshot, path) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.pool.reset_turnstile_breaker();
        (postcard::to_allocvec(&g.pool).ok(), g.pq_state_path.clone())
    };
    if let Some(bytes) = snapshot {
        persist_pq_pool_fsync(&path, &bytes);
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "turnstile_breaker_tripped": false,
    })))
}

async fn handle_ibc_v1_signed_header(
    State(st): State<PqHttpState>,
    Query(params): Query<HashMap<String, String>>,
) -> std::result::Result<Json<SimplexSignedHeaderDto>, StatusCode> {
    let height = params.get("height").and_then(|s| s.parse::<u64>().ok());
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let dto = g
        .tm_bridge
        .signed_header_dto(height)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(dto))
}

async fn handle_ibc_v1_packets(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let packets: Vec<serde_json::Value> = g
        .pool
        .pending_ibcv1_packets
        .iter()
        .map(|p| {
            serde_json::json!({
                "channel_id": p.channel_id,
                "sequence": p.sequence,
                "denom": p.denom,
                "asset_id": hex::encode(p.asset_id),
                "amount": p.amount.to_string(),
                "destination_address": p.destination_address,
                "return_address": p.return_address,
                "timeout_height": p.timeout_height,
                "timeout_timestamp": p.timeout_timestamp,
                "commitment_key": String::from_utf8_lossy(&p.commitment_key()),
                "commitment_hash": hex::encode(p.ics20_commitment_hash()),
                "ics20_json": String::from_utf8_lossy(&p.ics20_json_bytes()),
                "tx_effect_hash": hex::encode(p.tx_effect_hash),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "height": g.height,
        "count": packets.len(),
        "packets": packets,
    })))
}

async fn handle_ibc_v1_freeze_legacy(
    State(st): State<PqHttpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<FreezeLegacyRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    require_privileged_caller(peer, &headers, st.admin_token.as_deref())?;
    let (snapshot, path) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.pool.set_legacy_v1_frozen(req.frozen);
        (postcard::to_allocvec(&g.pool).ok(), g.pq_state_path.clone())
    };
    if let Some(bytes) = snapshot {
        persist_pq_pool_fsync(&path, &bytes);
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "legacy_v1_frozen": req.frozen,
        "ibc_v1_in_pq_pool": true,
    })))
}

async fn handle_ibc_v1_relay(
    State(st): State<PqHttpState>,
    Json(req): Json<IbcV1RelayRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if st.mainnet_mode {
        return Err((
            StatusCode::FORBIDDEN,
            "local-only /ibc/v1/relay is disabled in mainnet mode".to_string(),
        ));
    }
    if st.is_replicated_p2p {
        return Err((
            StatusCode::BAD_REQUEST,
            "local-only /ibc/v1/relay disabled in replicated P2P mode; submit IbcRelay via consensus tx".to_string(),
        ));
    }
    if req.messages.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "empty IBC relay batch".to_string()));
    }
    if req.messages.len() > 64 {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "IBC relay batch exceeds max 64 messages".to_string(),
        ));
    }
    // Optional PQ Ligerito fee tx verification via the live Simplex PQ submit channel
    if let Some(fee_hex) = &req.pq_fee_tx_hex {
        let tx_bytes = hex::decode(fee_hex.trim())
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid pq_fee_tx_hex: {e}")))?;
        if tx_bytes.len() > 512 * 1024 {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "PQ fee tx exceeds 512 KB cap".to_string()));
        }
        let (tx_reply, rx_reply) = oneshot::channel();
        st.pq_submit
            .send(PendingPqTx {
                tx_bytes,
                encrypted_memos: Vec::new(),
                swap_recipient: None,
                reply: tx_reply,
            })
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "simplex driver offline".to_string()))?;
        let res = tokio::time::timeout(Duration::from_secs(15), rx_reply)
            .await
            .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "PQ fee tx timed out".to_string()))?
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "driver dropped reply".to_string()))?;
        if !res.ok {
            return Err((
                StatusCode::BAD_REQUEST,
                res.error.unwrap_or_else(|| "PQ fee tx rejected".to_string()),
            ));
        }
    }

    // Parse raw protobuf Any messages `(type_url, value_bytes)` and execute through real Penumbra IBC!
    let mut raw_actions = Vec::with_capacity(req.messages.len());
    for msg in &req.messages {
        let type_url = msg
            .get("type_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing type_url in IBC relay message".to_string()))?;
        let value_hex = msg
            .get("value_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing value_hex in IBC relay message".to_string()))?;
        let value_bytes = hex::decode(value_hex.trim())
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid value_hex: {e}")))?;
        raw_actions.push((type_url.to_string(), value_bytes));
    }

    let (relay_reply, relay_rx) = oneshot::channel();
    st.ibc_relay_submit
        .send(PendingIbcRelay {
            raw_actions,
            reply: relay_reply,
        })
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "simplex driver offline".to_string()))?;
    let (height, tx_hash, events) = tokio::time::timeout(Duration::from_secs(15), relay_rx)
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "IBC relay execution timed out".to_string()))?
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "driver dropped IBC relay reply".to_string()))?
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let total_relayed = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".to_string()))?;
        g.ibc_relayed_msgs = g.ibc_relayed_msgs.saturating_add(req.messages.len() as u64);
        g.ibc_relayed_msgs
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "accepted_messages": req.messages.len(),
        "events_emitted": events.len(),
        "height": height,
        "tx_hash": tx_hash,
        "events": events,
        "total_relayed": total_relayed,
        "fee_mode": if req.pq_fee_tx_hex.is_some() { "ligerito-pq" } else { "relayer-pq-direct" },
    })))
}

#[derive(Debug, serde::Deserialize)]
struct TmJsonRpcRequest {
    #[serde(default)]
    id: serde_json::Value,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

fn decode_tm_tx_param(raw: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine as _;
    let trimmed = raw.trim().trim_matches('"');
    if let Some(hex_part) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        return hex::decode(hex_part).map_err(|e| anyhow!("invalid hex tx: {e}"));
    }
    if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        return Ok(b);
    }
    hex::decode(trimmed).map_err(|e| anyhow!("invalid tx encoding (expected 0x-hex or base64): {e}"))
}

async fn handle_tm_broadcast(
    st: &PqHttpState,
    method: &str,
    tx_param: &str,
) -> anyhow::Result<serde_json::Value> {
    if !st.submit_tx_limiter.allow() {
        return Err(anyhow!("rate limit exceeded for transaction broadcast"));
    }
    let tx_bytes = decode_tm_tx_param(tx_param)?;
    if tx_bytes.is_empty() || tx_bytes.len() > 512 * 1024 {
        return Err(anyhow!("transaction size must be between 1 and 524288 bytes"));
    }
    let hash_hex = hex::encode_upper(Sha256::digest(&tx_bytes));
    if method == "broadcast_tx_async" {
        st.v1_submit
            .send((tx_bytes, None))
            .map_err(|_| anyhow!("simplex mempool closed"))?;
        return Ok(serde_json::json!({
            "code": 0,
            "data": "",
            "log": "",
            "codespace": "",
            "hash": hash_hex,
        }));
    }
    let (tx, rx) = oneshot::channel();
    st.v1_submit
        .send((tx_bytes, Some(tx)))
        .map_err(|_| anyhow!("simplex mempool closed"))?;
    match tokio::time::timeout(Duration::from_secs(15), rx).await {
        Ok(Ok(Ok(()))) => Ok(serde_json::json!({
            "code": 0,
            "data": "",
            "log": "",
            "codespace": "",
            "hash": hash_hex,
        })),
        Ok(Ok(Err(e))) => Ok(serde_json::json!({
            "code": 1,
            "data": "",
            "log": e,
            "codespace": "penumbra",
            "hash": hash_hex,
        })),
        _ => Err(anyhow!("timed out waiting for Simplex block inclusion")),
    }
}

async fn handle_tm_jsonrpc_post(
    State(st): State<PqHttpState>,
    Json(req): Json<TmJsonRpcRequest>,
) -> Json<serde_json::Value> {
    let id = if req.id.is_null() {
        serde_json::json!(1)
    } else {
        req.id
    };
    let result = if req.method == "broadcast_tx_sync" || req.method == "broadcast_tx_async" {
        let tx_str = req
            .params
            .get("tx")
            .and_then(|v| v.as_str())
            .or_else(|| req.params.get(0).and_then(|v| v.as_str()))
            .unwrap_or("");
        handle_tm_broadcast(&st, &req.method, tx_str).await
    } else {
        match st.bridge.lock() {
            Ok(g) => g.tm_bridge.dispatch_tm_rpc(&req.method, &req.params),
            Err(_) => Err(anyhow!("bridge lock poisoned")),
        }
    };
    match result {
        Ok(res) => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": res,
        })),
        Err(e) => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32603,
                "message": "Internal error",
                "data": e.to_string(),
            }
        })),
    }
}

async fn handle_tm_jsonrpc_get(
    State(st): State<PqHttpState>,
    axum::extract::Path(method): axum::extract::Path<String>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Json<serde_json::Value> {
    let result = if method == "broadcast_tx_sync" || method == "broadcast_tx_async" {
        Err(anyhow!("transaction broadcast requires HTTP POST"))
    } else {
        let params_val = serde_json::to_value(params).unwrap_or_else(|_| serde_json::json!({}));
        match st.bridge.lock() {
            Ok(g) => g.tm_bridge.dispatch_tm_rpc(&method, &params_val),
            Err(_) => Err(anyhow!("bridge lock poisoned")),
        }
    };
    match result {
        Ok(res) => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": -1,
            "result": res,
        })),
        Err(e) => Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": -1,
            "error": {
                "code": -32603,
                "message": "Internal error",
                "data": e.to_string(),
            }
        })),
    }
}

async fn handle_pq_zoda_verify_latest(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let da = g.da_blocks.last().ok_or(StatusCode::NOT_FOUND)?;
    let subset: Vec<_> = da
        .shards
        .iter()
        .step_by(2)
        .take(da.config.k)
        .cloned()
        .collect();
    let ok = reconstruct_and_verify(&da.zoda_root, &subset).is_ok();
    Ok(Json(serde_json::json!({
        "zoda_root": hex::encode(da.zoda_root),
        "reconstructed_from_k": subset.len(),
        "ok": ok,
    })))
}

#[derive(serde::Deserialize)]
struct DaBlobUploadRequest {
    blob_hash: String,
    payload_hex: String,
}

/// Global on-disk quota for stored encrypted ZODA DA pin blobs (256 MiB).
/// Prevents unbounded disk exhaustion even under coordinated max-bucket pinning.
const MAX_DA_PINS_BYTES: u64 = 256 * 1024 * 1024;

/// `GET /da/pins` — public ZODA DA pinning buckets, locked deposit solvency, and active anonymous pins.
async fn handle_da_pins(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let pins: Vec<serde_json::Value> = g
        .pool
        .da_pins
        .active
        .values()
        .map(|rec| {
            let hash_hex = hex::encode(rec.blob_hash);
            let stored = g.da_pins_dir.join(format!("{hash_hex}.bin")).exists();
            serde_json::json!({
                "blob_hash": hash_hex,
                "bucket": rec.bucket.label(),
                "max_bytes": rec.bucket.max_bytes(),
                "deposit_uum": rec.deposit_uum,
                "pinned_epoch": rec.pinned_epoch,
                "zoda_root": rec.zoda_root.map(hex::encode),
                "blob_stored": stored,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "active_count": pins.len(),
        "total_locked_deposit_uum": g.pool.da_pins.total_locked_deposit_uum,
        "stored_bytes": g.da_stored_bytes,
        "max_stored_bytes": MAX_DA_PINS_BYTES,
        "buckets": [
            { "name": "Small4Kb", "label": "4KB", "max_bytes": 4096, "deposit_uum": 1_000_000 },
            { "name": "Medium64Kb", "label": "64KB", "max_bytes": 65536, "deposit_uum": 10_000_000 },
            { "name": "Large1Mb", "label": "1MB", "max_bytes": 1_048_576, "deposit_uum": 100_000_000 },
        ],
        "pins": pins,
    })))
}

/// `POST /da/blob` — upload encrypted padded ciphertext for an ALREADY-PINNED `blob_hash`.
/// Rejects unpinned blobs (`403`), already-stored pins (`409`, anti-reupload CPU/fsync DoS),
/// oversized blobs (`413`), global disk cap overflow (`507`), and hash mismatches (`400`);
/// ZODA-encodes and persists once per pin.
async fn handle_da_blob_upload(
    State(st): State<PqHttpState>,
    Json(req): Json<DaBlobUploadRequest>,
) -> std::result::Result<Json<serde_json::Value>, (StatusCode, String)> {
    if !st.public_mutation_limiter.allow() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for DA blob upload".into(),
        ));
    }
    let raw_hash = hex::decode(req.blob_hash.trim())
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid blob_hash hex".into()))?;
    let blob_hash: [u8; 32] = raw_hash
        .as_slice()
        .try_into()
        .map_err(|_| (StatusCode::BAD_REQUEST, "blob_hash must be 32 bytes".into()))?;
    let hash_hex = hex::encode(blob_hash);

    struct DaUploadGuard {
        bridge: Arc<Mutex<PqBridgeState>>,
        hash: Hash32,
    }
    impl Drop for DaUploadGuard {
        fn drop(&mut self) {
            if let Ok(mut g) = self.bridge.lock() {
                g.da_uploads_in_flight.remove(&self.hash);
            }
        }
    }

    // Gate BEFORE hex-decoding or ZODA-encoding: must have an active on-chain pin,
    // must NOT already be uploaded or in flight (prevents concurrent quota/CPU races), and
    // hex length must fit within the paid bucket.
    let (max_bytes, zoda_cfg, da_dir) = {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let rec = g.pool.da_pins.active.get(&blob_hash).ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                "blob_hash has no active shielded PinReceipt on-chain".into(),
            )
        })?;
        let blob_path = g.da_pins_dir.join(format!("{hash_hex}.bin"));
        if rec.zoda_root.is_some() || blob_path.exists() {
            return Err((
                StatusCode::CONFLICT,
                "blob already stored and ZODA-encoded for this pin".into(),
            ));
        }
        let max_b = rec.bucket.max_bytes();
        let cfg = g.zoda_cfg;
        let dir = g.da_pins_dir.clone();
        if !g.da_uploads_in_flight.insert(blob_hash) {
            return Err((
                StatusCode::CONFLICT,
                "upload already in flight for this blob_hash".into(),
            ));
        }
        (max_b, cfg, dir)
    };
    let _upload_guard = DaUploadGuard {
        bridge: st.bridge.clone(),
        hash: blob_hash,
    };

    let payload_hex = req.payload_hex.trim();
    if payload_hex.is_empty() || payload_hex.len() > max_bytes.saturating_mul(2) {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "payload hex length {} exceeds bucket max {} bytes",
                payload_hex.len(),
                max_bytes
            ),
        ));
    }
    let payload = hex::decode(payload_hex)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid payload_hex".into()))?;

    if payload.is_empty() || payload.len() > max_bytes {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("payload {} bytes exceeds bucket max {max_bytes}", payload.len()),
        ));
    }
    let domain_h = blake3_hash(b"penumbra2-da-blob-v1", &payload);
    if domain_h != blob_hash {
        return Err((
            StatusCode::BAD_REQUEST,
            "payload BLAKE3('penumbra2-da-blob-v1', payload) does not match blob_hash".into(),
        ));
    }

    // Pre-check global disk quota before burning CPU on ZODA RS encoding.
    {
        let g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        if g.da_stored_bytes.saturating_add(payload.len() as u64) > MAX_DA_PINS_BYTES {
            return Err((
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "DA pin disk quota exceeded ({} + {} > {} bytes)",
                    g.da_stored_bytes,
                    payload.len(),
                    MAX_DA_PINS_BYTES
                ),
            ));
        }
    }

    let encoded = tokio::task::spawn_blocking(move || encode_block_da(&payload, zoda_cfg).map(|e| (e, payload)))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("ZODA join failed: {e}")))?
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("ZODA encode failed: {e}")))?;
    let (encoded, payload) = encoded;
    let blob_path = da_dir.join(format!("{hash_hex}.bin"));

    // Reserve pin/quota under lock, persist blob on spawn_blocking, then finalize record.
    let payload_len = payload.len() as u64;
    {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        let Some(rec) = g.pool.da_pins.active.get(&blob_hash) else {
            return Err((
                StatusCode::FORBIDDEN,
                "blob_hash pin was removed before upload completed".into(),
            ));
        };
        if rec.zoda_root.is_some() || blob_path.exists() {
            return Err((
                StatusCode::CONFLICT,
                "blob already stored and ZODA-encoded for this pin".into(),
            ));
        }
        if g.da_stored_bytes.saturating_add(payload_len) > MAX_DA_PINS_BYTES {
            return Err((
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "DA pin disk quota exceeded ({} + {} > {} bytes)",
                    g.da_stored_bytes,
                    payload_len,
                    MAX_DA_PINS_BYTES
                ),
            ));
        }
        g.da_stored_bytes = g.da_stored_bytes.saturating_add(payload_len);
    }
    let bp_write = blob_path.clone();
    let payload_write = payload.clone();
    let write_res = tokio::task::spawn_blocking(move || atomic_write_fsync(&bp_write, &payload_write))
        .await
        .map_err(|e| format!("DA write join failed: {e}"))
        .and_then(|r| r);
    if let Err(e) = write_res {
        if let Ok(mut g) = st.bridge.lock() {
            g.da_stored_bytes = g.da_stored_bytes.saturating_sub(payload_len);
        }
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to persist DA blob: {e}"),
        ));
    }
    {
        let mut g = st
            .bridge
            .lock()
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned".into()))?;
        if let Some(rec) = g.pool.da_pins.active.get_mut(&blob_hash) {
            rec.zoda_root = Some(encoded.zoda_root);
        } else {
            g.da_stored_bytes = g.da_stored_bytes.saturating_sub(payload_len);
            let _ = std::fs::remove_file(&blob_path);
            return Err((
                StatusCode::FORBIDDEN,
                "blob_hash pin was removed while writing blob".into(),
            ));
        }
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "blob_hash": hash_hex,
        "bytes": payload.len(),
        "zoda_root": hex::encode(encoded.zoda_root),
    })))
}

/// `GET /da/blob/:hash` — fetch an actively pinned encrypted ZODA DA blob.
async fn handle_da_blob_get(
    State(st): State<PqHttpState>,
    Path(hash_hex): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let raw_hash = hex::decode(hash_hex.trim()).map_err(|_| StatusCode::BAD_REQUEST)?;
    let blob_hash: [u8; 32] = raw_hash
        .as_slice()
        .try_into()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let (bucket_label, zoda_root, blob_path) = {
        let g = st
            .bridge
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let rec = g
            .pool
            .da_pins
            .active
            .get(&blob_hash)
            .ok_or(StatusCode::NOT_FOUND)?;
        let path = g
            .da_pins_dir
            .join(format!("{}.bin", hex::encode(blob_hash)));
        (rec.bucket.label(), rec.zoda_root, path)
    };
    let payload = std::fs::read(&blob_path).map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({
        "blob_hash": hex::encode(blob_hash),
        "bucket": bucket_label,
        "bytes": payload.len(),
        "zoda_root": zoda_root.map(hex::encode),
        "payload_hex": hex::encode(payload),
    })))
}

/// `GET /consensus/faults` — verified slashable Simplex equivocation faults (`DoubleNotarize`, `NullifyAndFinalize`).
async fn handle_consensus_faults(
    State(st): State<PqHttpState>,
) -> std::result::Result<Json<serde_json::Value>, StatusCode> {
    let g = st
        .bridge
        .lock()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({
        "count": g.consensus_faults.len(),
        "faults": g.consensus_faults,
    })))
}

/// Start the FULL Penumbra node (`penumbra_sdk_app::App` + gRPC/gRPC-Web `:8080` + DEX + `penumbra-2`
/// PQ shielded pool) driven directly by Commonware-style Simplex BFT + ZODA DA (no CometBFT!).
///
/// When `p2p_opts` is `Some(...)`, runs as ONE isolated-secret validator in a multi-process
/// X25519+ML-KEM-768 TCP P2P Simplex BFT + ZODA cluster replicating BOTH v1 `App` AND v2 PQ pool!
#[allow(clippy::too_many_arguments)]
pub async fn run_simplex_node(
    home: Option<PathBuf>,
    chain_id: String,
    grpc_bind: SocketAddr,
    pq_rpc_bind: SocketAddr,
    admin_rpc_bind: SocketAddr,
    slot_ms: u64,
    empty_block_interval_ms: u64,
    validators: usize,
    seed_dex: bool,
    p2p_opts: Option<SimplexP2pOptions>,
    observer_opts: Option<SimplexObserverOptions>,
    unsafe_devnet: bool,
    retention: cnidarium::RetentionPolicy,
) -> Result<()> {
    let data_dir = match home {
        Some(h) => h,
        None => std::env::temp_dir().join(format!("penumbra2-simplex-{}", now_unix_ms())),
    };
    let rocksdb_dir = data_dir.join("rocksdb");
    std::fs::create_dir_all(&rocksdb_dir)
        .with_context(|| format!("failed to create {}", rocksdb_dir.display()))?;

    let mainnet_mode = is_mainnet_mode(&chain_id, unsafe_devnet);
    let simplex_epoch_state_path = data_dir.join("simplex_epoch_state.json");
    let persisted_simplex_epoch = if p2p_opts.is_none() && observer_opts.is_none() {
        load_simplex_epoch_state(&simplex_epoch_state_path)
    } else {
        None
    };
    let initial_view: u64 = persisted_simplex_epoch
        .as_ref()
        .map(|(v, _)| v.saturating_add(1))
        .unwrap_or(0);
    let restored_last_view: u64 = persisted_simplex_epoch
        .as_ref()
        .map(|(v, _)| *v)
        .unwrap_or(0);
    let restored_epoch_rotation_proofs: BTreeMap<u64, Vec<u8>> = persisted_simplex_epoch
        .map(|(_, p)| p)
        .unwrap_or_default();

    // Resolve validator set & keys BEFORE genesis so multi-process P2P validators derive a
    // bit-for-bit identical v1+v2 genesis JMT root without sharing any private keys.
    let (
        validators,
        mut simplex_nodes,
        mut identities,
        zoda_cfg,
        p2p_loaded,
        initial_validator_entries,
        node_genesis_unix_ms,
        node_nullify_timeout_ms,
        node_epoch_upper_depth,
    ) = if let Some(ref opts) = p2p_opts {
        let n = opts.peers.len();
        let validator_seed = match opts.validator_seed_file.as_deref() {
            Some(p) => Some(crate::pq::load_validator_seed_file(p, mainnet_mode)?),
            None => None,
        };
        let (validator_identities, validator_bonsai_pks) =
            match opts.validators_public_file.as_deref() {
                Some(p) => {
                    let (ids, pks) = crate::pq::load_validators_public_bundle(p)?;
                    (Some(ids), pks)
                }
                None => (None, None),
            };
        let pub_ids: Vec<ValidatorIdentity> = if let Some(ref ids) = validator_identities {
            ids.clone()
        } else {
            (0..n)
                .map(|i| {
                    SimplexValidatorNode::new(
                        i,
                        [0x10u8.wrapping_add(i as u8); 32],
                        0,
                        EPOCH_UPPER_DEPTH,
                    )
                    .public_identity()
                })
                .collect()
        };
        let entries = build_validator_public_entries(
            &pub_ids,
            validator_bonsai_pks.as_deref().unwrap_or(&[]),
            &[],
        );
        let zoda = ZodaConfig {
            k: opts.zoda_k.clamp(1, n),
            n,
        };
        // ZERO other validators' private signers in memory in P2P mode!
        (
            n,
            Vec::new(),
            pub_ids,
            zoda,
            Some((
                opts.clone(),
                validator_seed,
                validator_identities,
                validator_bonsai_pks,
            )),
            entries,
            opts.genesis_unix_ms,
            opts.nullify_timeout_ms,
            opts.epoch_upper_depth.unwrap_or(EPOCH_UPPER_DEPTH),
        )
    } else if let Some(ref obs) = observer_opts {
        let (ids, entries) = if let Some(p) = obs.validators_public_file.as_deref() {
            let (ids, pks) = crate::pq::load_validators_public_bundle(p)?;
            let entries = build_validator_public_entries(&ids, pks.as_deref().unwrap_or(&[]), &[]);
            (ids, entries)
        } else {
            let ids: Vec<ValidatorIdentity> = (0..validators)
                .map(|i| {
                    SimplexValidatorNode::new(i, [0x10u8.wrapping_add(i as u8); 32], 0, 4)
                        .public_identity()
                })
                .collect();
            let entries = build_validator_public_entries(&ids, &[], &[]);
            (ids, entries)
        };
        let n = ids.len().max(1);
        let zoda = ZodaConfig {
            k: 3.min(n),
            n,
        };
        (n, Vec::new(), ids, zoda, None, entries, 0, 2000, 4)
    } else {
        let initial_epoch = initial_view / 512;
        let initial_base_view = initial_epoch.saturating_mul(512);
        let seeds: Vec<[u8; 32]> = (0..validators)
            .map(|i| {
                if initial_epoch == 0 {
                    [0x10u8 + i as u8; 32]
                } else {
                    blake3_hash(
                        b"penumbra2-simplex-epoch-seed",
                        format!("{i}:{initial_epoch}").as_bytes(),
                    )
                }
            })
            .collect();
        let nodes: Vec<SimplexValidatorNode> = seeds
            .iter()
            .enumerate()
            .map(|(i, seed)| SimplexValidatorNode::new(i, *seed, initial_base_view, 4))
            .collect();
        let ids: Vec<ValidatorIdentity> = nodes.iter().map(|n| n.public_identity()).collect();
        let bpks: Vec<[u8; 40]> = seeds
            .iter()
            .map(validator_bonsai_pk_from_seed)
            .collect();
        let entries = build_validator_public_entries(&ids, &bpks, &[]);
        let zoda = ZodaConfig {
            k: 3.min(validators),
            n: validators,
        };
        if initial_view > 0 {
            tracing::info!(
                initial_view,
                initial_epoch,
                initial_base_view,
                restored_rotations = restored_epoch_rotation_proofs.len(),
                "restored persisted Simplex view and epoch rotation state"
            );
        }
        (validators, nodes, ids, zoda, None, entries, 0, 2000, 4)
    };
    let node_role = if observer_opts.is_some() {
        "observer".to_string()
    } else if p2p_loaded.is_some() {
        "validator".to_string()
    } else {
        "devnet".to_string()
    };

    let storage = Storage::load_with_retention(rocksdb_dir, SUBSTORE_PREFIXES.to_vec(), retention)
        .await
        .context("failed to initialize cnidarium storage")?;
    tracing::info!(?retention, "initialized cnidarium storage");

    let mut app = App::new(storage.latest_snapshot());
    let existing_height = storage.latest_snapshot().get_block_height().await.ok();
    let mut current_height = existing_height.unwrap_or(0);
    let mut last_app_hash = storage
        .latest_snapshot()
        .root_hash()
        .await
        .map(|r| r.0)
        .unwrap_or([0u8; 32]);
    let mut last_committed_pq_root: Option<[u8; 32]> = None;
    let mut last_committed_rollups_root: Option<[u8; 32]> = None;
    if existing_height.is_some() && !App::is_ready(storage.latest_snapshot()).await {
        anyhow::bail!(
            "chain is HALTED for governance upgrade at height={} app_hash={} — run `pd migrate simplex-upgrade --home {}` before restarting",
            current_height,
            hex::encode(last_app_hash),
            data_dir.display()
        );
    }

    let v1_validators = if p2p_loaded.is_some() {
        load_deterministic_v1_validators(&chain_id, &identities)?
    } else {
        load_v1_validators(&data_dir, validators, existing_height.is_none())?
    };
    let v1_commit_votes = v1_commit_votes(&v1_validators);
    if existing_height.is_none() {
        let mut genesis = GenesisContent::default();
        genesis.chain_id = chain_id.clone();
        for v in &v1_validators {
            let delegation = penumbra_sdk_stake::DelegationToken::from(&v.validator.identity_key).denom();
            genesis.shielded_pool_content.allocations.push(penumbra_sdk_shielded_pool::genesis::Allocation {
                raw_amount: V1_VALIDATOR_STAKE.into(),
                raw_denom: delegation.to_string(),
                address: v.address.clone(),
            });
            genesis.shielded_pool_content.allocations.push(penumbra_sdk_shielded_pool::genesis::Allocation {
                raw_amount: V1_VALIDATOR_FEE_UM.into(),
                raw_denom: "upenumbra".to_string(),
                address: v.address.clone(),
            });
            genesis.stake_content.validators.push(v.validator.clone().into());
        }
        tracing::info!(n = v1_validators.len(), dir = %v1_validator_dir(&data_dir).display(), "penumbra-1 genesis validators");
        // genesis-only override of the governance voting period (blocks), for test networks
        if let Some(b) = std::env::var("PENUMBRA_SIMPLEX_PROPOSAL_VOTING_BLOCKS").ok().and_then(|v| v.parse::<u64>().ok()) {
            genesis.governance_content.governance_params.proposal_voting_blocks = b;
        }
        // Ensure USDC is a fixed DEX routing candidate alongside UM!
        if let Some(usdc) = REGISTRY.parse_denom(NOBLE_USDC_DENOM) {
            genesis.dex_content.dex_params.fixed_candidates.push(usdc.id());
        }
        if let Some(taz) = REGISTRY.parse_denom("TAZ") {
            genesis.dex_content.dex_params.fixed_candidates.push(taz.id());
        }
        if let Some(btc_test) = REGISTRY.parse_denom("BTC.test") {
            genesis.dex_content.dex_params.fixed_candidates.push(btc_test.id());
        }
        if let Some(eth_sep) = REGISTRY.parse_denom("ETH.sep") {
            genesis.dex_content.dex_params.fixed_candidates.push(eth_sep.id());
        }
        app.init_chain(&AppState::Content(genesis)).await;
        if seed_dex {
            seed_initial_dex_liquidity(&mut app, &chain_id, p2p_loaded.is_some()).await?;
        }
        let root = app.commit(storage.clone()).await;
        last_app_hash = root.0;
        tracing::info!(
            %chain_id,
            app_hash = %hex::encode(last_app_hash),
            data_dir = %data_dir.display(),
            replicated_p2p = p2p_loaded.is_some(),
            "initialized full Penumbra App genesis for Simplex BFT"
        );
    }

    // Reconcile any interrupted block commit between Cnidarium `app.commit()` and `evm_qmdb`.
    reconcile_pending_qmdb_batch(&data_dir, current_height, &last_app_hash)?;

    // Spawn the real multi-process replicated Simplex BFT + ZODA P2P driver if configured.
    let mut replicated_driver = if let Some((
        opts,
        validator_seed,
        validator_identities,
        validator_bonsai_pks,
    )) = p2p_loaded
    {
        let initial_replicated_app_hash = if current_height > 0 {
            penumbra_consensus_simplex::QmdbStore::open(data_dir.join("evm_qmdb"))
                .ok()
                .filter(|s| s.active_keys() > 0)
                .map(|s| s.root())
                .unwrap_or(last_app_hash)
        } else {
            last_app_hash
        };
        let (handle, rx) = spawn_replicated_simplex_driver(ReplicatedP2pConfig {
            validator_index: opts.validator_index,
            p2p_bind: opts.p2p_bind,
            peers: opts.peers,
            zoda_k: opts.zoda_k,
            slot_ms,
            genesis_unix_ms: opts.genesis_unix_ms,
            nullify_timeout_ms: opts.nullify_timeout_ms,
            validator_seed,
            validator_identities,
            validator_bonsai_pks,
            epoch_upper_depth: opts.epoch_upper_depth,
            data_dir: Some(data_dir.clone()),
            mainnet_mode,
            initial_height: current_height,
            initial_app_hash: initial_replicated_app_hash,
        })
        .await
        .map_err(|e| anyhow!("start replicated Simplex P2P driver: {e}"))?;
        Some((handle, rx))
    } else {
        None
    };

    let custody_info =
        CustodyEpochInfo::for_validators(0, identities.iter().map(|v| v.validator_id).collect());

    let default_stakes: Vec<u64> = if validators == 7 {
        vec![30_000, 22_000, 16_000, 12_000, 10_000, 6_000, 4_000]
    } else {
        (0..validators)
            .map(|i| ((validators - i) as u64) * 10_000)
            .collect()
    };
    let stake_pairs: Vec<(usize, u64)> = default_stakes
        .iter()
        .enumerate()
        .map(|(i, &s)| (i, s))
        .collect();
    let stake_allocation = StakeWeightedAllocation::from_stakes(&stake_pairs, 100)
        .map_err(|e| anyhow!("stake allocation: {e}"))?;

    let mut proxy_registry = EscrowProxyRegistry::new();
    let mut proxy_signers = BTreeMap::new();
    for (i, &stake) in default_stakes.iter().enumerate() {
        let root_id = identities[i].validator_id;
        proxy_registry.register_validator_vault(i, root_id, stake);
        let hot_seed = blake3_hash(b"penumbra2-initial-proxy-seed", &(i as u64).to_le_bytes());
        let hot_node = SimplexValidatorNode::new(i, hot_seed, 0, 2);
        proxy_registry
            .mint_operator_nft(
                i,
                EscrowProxyScope::OPERATOR_DEFAULT,
                hot_node.public_identity(),
                0,
                None,
                format!("escrow-box-{i}"),
            )
            .map_err(|e| anyhow!("mint initial EscrowOperatorNFT #{i}: {e}"))?;
        proxy_signers.insert(i, (hot_seed, hot_node));
    }

    tracing::info!(
        validators,
        frost_threshold = stake_allocation.threshold,
        frost_total_shares = stake_allocation.total_shares,
        "running Quantum-Recoverable stake-weighted 67-of-100 DKG (GF(2^32) + Orchard BLAKE2b + BIP-341 TapLeaf)"
    );
    let mut val_roots_buf = Vec::with_capacity(identities.len() * 16);
    for id in &identities {
        val_roots_buf.extend_from_slice(&id.epoch_root);
    }
    let validator_pq_root = blake3_hash(b"penumbra2-validator-pq-epoch-root", &val_roots_buf);
    let custody_rpc_url = std::env::var("PENUMBRA_CUSTODY_RPC_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let allow_devnet_custody = !mainnet_mode
        && std::env::var("PENUMBRA_ALLOW_DEVNET_CUSTODY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let external_custody_only =
        mainnet_mode || observer_opts.is_some() || (replicated_driver.is_some() && !allow_devnet_custody);

    let (zcash_vault, zcash_frost) = if external_custody_only {
        tracing::info!(
            mainnet_mode,
            replicated_p2p = replicated_driver.is_some(),
            custody_rpc_url = custody_rpc_url.as_deref().unwrap_or("unconfigured"),
            "single-process Zcash Orchard sk custody DISABLED (external threshold custody mode)"
        );
        let zcash_network_env =
            std::env::var("ZCASH_NETWORK").unwrap_or_else(|_| "test".to_string());
        let default_zidecar_url = if zcash_network_env.eq_ignore_ascii_case("main")
            || zcash_network_env.eq_ignore_ascii_case("mainnet")
        {
            "http://10.7.0.201:50051".to_string()
        } else {
            "http://10.7.0.202:50051".to_string()
        };
        let zcash_zidecar_url =
            std::env::var("ZCASH_ZIDECAR_URL").unwrap_or(default_zidecar_url);
        let mut watch_ufvk = std::env::var("ZCASH_WATCH_UFVK")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if watch_ufvk.is_none() {
            if let Some(ref coord_url) = custody_rpc_url {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(4))
                    .build()
                    .ok();
                if let Some(c) = client {
                    let mut req = c.get(format!("{}/info", coord_url.trim_end_matches('/')));
                    if let Ok(tok) = std::env::var("PENUMBRA_CUSTODY_RPC_TOKEN") {
                        if !tok.trim().is_empty() {
                            req = req.bearer_auth(tok.trim());
                        }
                    }
                    if let Ok(resp) = req.send().await {
                        if resp.status().is_success() {
                            if let Ok(raw) = read_bounded_response_bytes(resp, 2 * 1024 * 1024).await {
                                if let Ok(info) = serde_json::from_slice::<crate::custody_daemon::CoordinatorInfoDto>(&raw) {
                                    watch_ufvk = info
                                        .orchard_ufvk
                                        .filter(|u| !u.trim().is_empty());
                                }
                            }
                        }
                    }
                }
            }
        }
        let watch_vault = match watch_ufvk {
            Some(ref ufvk_str) => {
                match crate::zcash_scanner::ZcashVaultRuntime::load_or_create_watch_only(
                    &data_dir,
                    &zcash_network_env,
                    zcash_zidecar_url.clone(),
                    ufvk_str,
                ) {
                    Ok(rt) => {
                        tracing::info!(
                            zcash_network = %rt.network_label,
                            zcash_ua = %rt.default_ua,
                            zidecar_url = %rt.zidecar_url,
                            "loaded watch-only Zcash Orchard UFVK scanner (ZERO spending keys in pd)"
                        );
                        Some(Arc::new(Mutex::new(rt)))
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to init watch-only Zcash UFVK scanner");
                        None
                    }
                }
            }
            None => None,
        };
        let zf = ZcashFrostCommittee::run_quantum_recoverable_dkg(0, stake_allocation.clone())
            .map_err(|e| anyhow!("zcash QR frost public committee init: {e}"))?;
        (watch_vault, zf)
    } else {
        let zcash_network_env =
            std::env::var("ZCASH_NETWORK").unwrap_or_else(|_| "test".to_string());
        let default_zidecar_url = if zcash_network_env.eq_ignore_ascii_case("main")
            || zcash_network_env.eq_ignore_ascii_case("mainnet")
        {
            "http://10.7.0.201:50051".to_string()
        } else {
            "http://10.7.0.202:50051".to_string()
        };
        let zcash_zidecar_url =
            std::env::var("ZCASH_ZIDECAR_URL").unwrap_or(default_zidecar_url);
        let zcash_vault_rt = crate::zcash_scanner::ZcashVaultRuntime::load_or_create(
            &data_dir,
            &zcash_network_env,
            zcash_zidecar_url.clone(),
        )
        .map_err(|e| anyhow!("init persisted Zcash Orchard vault: {e}"))?;
        tracing::info!(
            zcash_network = %zcash_vault_rt.network_label,
            zcash_ua = %zcash_vault_rt.default_ua,
            zidecar_url = %zcash_vault_rt.zidecar_url,
            routes = zcash_vault_rt.routes.len(),
            "loaded persisted Zcash Orchard devnet custody vault"
        );
        let sk_for_devnet = zcash_vault_rt
            .sk
            .ok_or_else(|| anyhow!("devnet Zcash vault missing spending key"))?;
        let zf = ZcashFrostCommittee::from_orchard_sk(
            0,
            stake_allocation.clone(),
            sk_for_devnet,
        )
        .map_err(|e| anyhow!("zcash QR frost DKG: {e}"))?;
        (Some(Arc::new(Mutex::new(zcash_vault_rt))), zf)
    };
    let bitcoin_frost = BitcoinTaprootCommittee::run_quantum_recoverable_dkg(
        0,
        stake_allocation.clone(),
        validator_pq_root,
    )
    .map_err(|e| anyhow!("bitcoin QR frost DKG: {e}"))?;

    let pq_state_path = data_dir.join("pq_pool_state.postcard");
    let migration_mints_path = data_dir.join("pq_migration_mints.json");
    let restored_migration_mints: Vec<MigrationMintDto> = std::fs::read(&migration_mints_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let compute_state_path = data_dir.join("compute_market.postcard");
    // P0-C Atomic Recovery: prefer Cnidarium's JMT-committed `pq_pool/snapshot` + `pq_pool/compute_snapshot`
    // (written inside the exact same RocksDB WriteBatch as `Header.app_hash` & `pq_pool/state_root`)
    // and cryptographically verify `state_commitment() == pq_pool/state_root`. Fall back to legacy
    // sidecar postcard files ONLY when upgrading an older data_dir that has no JMT snapshot yet.
    use cnidarium::StateRead as _;
    let jmt_snap = storage.latest_snapshot();
    let jmt_pool_bytes = match jmt_snap.nonverifiable_get_raw(b"pq_pool/snapshot").await.ok().flatten() {
        Some(b) => Some(b),
        None => jmt_snap.get_raw("pq_pool/snapshot").await.ok().flatten(),
    };
    let jmt_root_bytes = jmt_snap.get_raw("pq_pool/state_root").await.ok().flatten();
    let jmt_compute_bytes = match jmt_snap.nonverifiable_get_raw(b"pq_pool/compute_snapshot").await.ok().flatten() {
        Some(b) => Some(b),
        None => jmt_snap.get_raw("pq_pool/compute_snapshot").await.ok().flatten(),
    };
    let jmt_da_pins_bytes = match jmt_snap.nonverifiable_get_raw(b"pq_pool/da_pins_snapshot").await.ok().flatten() {
        Some(b) => Some(b),
        None => jmt_snap.get_raw("pq_pool/da_pins_snapshot").await.ok().flatten(),
    };
    let jmt_gov_registry_bytes = jmt_snap
        .nonverifiable_get_raw(b"pq_pool/gov_registry_snapshot")
        .await
        .ok()
        .flatten();
    let jmt_rollups_bytes = jmt_snap
        .nonverifiable_get_raw(b"pq_pool/syndicate_rollups_snapshot")
        .await
        .ok()
        .flatten();
    let loaded_rollups: penumbra_consensus_simplex::syndicate_rollup::SyndicateRollupStore =
        if let Some(bytes) = jmt_rollups_bytes {
            let mut s: penumbra_consensus_simplex::syndicate_rollup::SyndicateRollupStore =
                serde_json::from_slice(&bytes)
                    .or_else(|_| penumbra_consensus_simplex::syndicate_rollup::SyndicateRollupStore::from_postcard_compat(&bytes))
                    .map_err(|e| anyhow::anyhow!("cannot decode Cnidarium pq_pool/syndicate_rollups_snapshot: {e}"))?;
            s.migrate_legacy_balances();
            s
        } else {
            let new_path = data_dir.join("syndicate_rollups.json");
            let legacy_path = data_dir.join("voc_rollups.json");
            let load_path = if new_path.exists() || !legacy_path.exists() {
                &new_path
            } else {
                &legacy_path
            };
            penumbra_consensus_simplex::syndicate_rollup::SyndicateRollupStore::load_strict(load_path)
                .map_err(|e| anyhow::anyhow!("{e}"))?
        };
    let loaded_compute: Option<penumbra_pq_pool::ComputeMarket> = if let Some(bytes) = jmt_compute_bytes {
        match postcard::from_bytes::<penumbra_pq_pool::ComputeMarket>(&bytes) {
            Ok(m) => Some(m),
            Err(e) => anyhow::bail!("cannot decode Cnidarium pq_pool/compute_snapshot: {e}"),
        }
    } else if let Ok(bytes) = std::fs::read(&compute_state_path) {
        match postcard::from_bytes::<penumbra_pq_pool::ComputeMarket>(&bytes) {
            Ok(m) => Some(m),
            // never start an empty market over a file we could not read: credits would lose backing
            Err(e) => anyhow::bail!("cannot decode {}: {e}", compute_state_path.display()),
        }
    } else {
        None
    };
    let loaded_da_pins: Option<penumbra_pq_pool::DaPinRegistry> = match jmt_da_pins_bytes {
        Some(bytes) => match postcard::from_bytes::<penumbra_pq_pool::DaPinRegistry>(&bytes) {
            Ok(pins) => Some(pins),
            Err(e) => anyhow::bail!("cannot decode Cnidarium pq_pool/da_pins_snapshot: {e}"),
        },
        None => None,
    };
    let loaded_gov_registry: Option<penumbra_pq_pool::GovProposalRegistry> =
        match jmt_gov_registry_bytes {
            Some(bytes) => {
                match postcard::from_bytes::<penumbra_pq_pool::GovProposalRegistry>(&bytes) {
                    Ok(reg) => Some(reg),
                    Err(e) => {
                        anyhow::bail!("cannot decode Cnidarium pq_pool/gov_registry_snapshot: {e}")
                    }
                }
            }
            None => None,
        };
    let mut pq_pool = if let Some(bytes) = jmt_pool_bytes {
        let mut restored = PqShieldedPool::from_postcard_compat(&bytes)
            .ok_or_else(|| anyhow!("corrupt Cnidarium pq_pool/snapshot"))?;
        if let Some(ref m) = loaded_compute {
            restored.compute = m.clone();
        }
        if let Some(ref pins) = loaded_da_pins {
            restored.da_pins = pins.clone();
        }
        if let Some(ref reg) = loaded_gov_registry {
            restored.gov_registry = reg.clone();
        }
        if let Some(expected_root) = jmt_root_bytes.as_deref() {
            let actual_root = restored.state_commitment();
            if expected_root != actual_root.as_slice() {
                let recovered_disk = std::fs::read(&pq_state_path)
                    .ok()
                    .and_then(|db| PqShieldedPool::from_postcard_compat(&db))
                    .map(|mut disk| {
                        if let Some(ref m) = loaded_compute {
                            disk.compute = m.clone();
                        }
                        if let Some(ref pins) = loaded_da_pins {
                            disk.da_pins = pins.clone();
                        }
                        if let Some(ref reg) = loaded_gov_registry {
                            disk.gov_registry = reg.clone();
                        }
                        disk
                    })
                    .filter(|disk| disk.state_commitment().as_slice() == expected_root);
                if let Some(disk) = recovered_disk {
                    tracing::warn!(
                        expected = %hex::encode(expected_root),
                        stale_jmt = %hex::encode(actual_root),
                        notes = disk.state_tree.len(),
                        "recovered pq_pool from disk postcard matching Cnidarium pq_pool/state_root"
                    );
                    disk
                } else {
                    anyhow::bail!(
                        "Cnidarium pq_pool/snapshot state_commitment mismatch: expected {}, got {}",
                        hex::encode(expected_root),
                        hex::encode(actual_root),
                    );
                }
            } else {
                tracing::info!(
                    notes = restored.state_tree.len(),
                    epoch = restored.nullifiers.current_epoch,
                    "restored atomic penumbra-2 PqShieldedPool state from Cnidarium JMT"
                );
                restored
            }
        } else {
            tracing::info!(
                notes = restored.state_tree.len(),
                epoch = restored.nullifiers.current_epoch,
                "restored atomic penumbra-2 PqShieldedPool state from Cnidarium JMT"
            );
            restored
        }
    } else {
        match std::fs::read(&pq_state_path)
            .ok()
            .and_then(|bytes| PqShieldedPool::from_postcard_compat(&bytes))
        {
            Some(mut restored) => {
                if let Some(ref m) = loaded_compute {
                    restored.compute = m.clone();
                }
                if let Some(ref pins) = loaded_da_pins {
                    restored.da_pins = pins.clone();
                }
                if let Some(ref reg) = loaded_gov_registry {
                    restored.gov_registry = reg.clone();
                }
                tracing::info!(
                    path = %pq_state_path.display(),
                    notes = restored.state_tree.len(),
                    epoch = restored.nullifiers.current_epoch,
                    "restored persisted penumbra-2 PqShieldedPool state from legacy disk file"
                );
                restored
            }
            None => {
                let mut fresh = PqShieldedPool::new();
                if let Some(ref m) = loaded_compute {
                    fresh.compute = m.clone();
                }
                if let Some(ref pins) = loaded_da_pins {
                    fresh.da_pins = pins.clone();
                }
                if let Some(ref reg) = loaded_gov_registry {
                    fresh.gov_registry = reg.clone();
                }
                fresh
            }
        }
    };
    pq_pool.ensure_spent_nf_tree_synced();
    let da_pins_dir = data_dir.join("da_pins");
    let _ = std::fs::create_dir_all(&da_pins_dir);
    let initial_da_stored_bytes: u64 = std::fs::read_dir(&da_pins_dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("bin"))
        .filter_map(|e| e.metadata().ok().map(|m| m.len()))
        .fold(0u64, u64::saturating_add);
    if mainnet_mode {
        pq_pool.min_security_profile = penumbra_pq_pool::SecurityProfile::Qrom128;
        if pq_pool.turnstile_window_bps == 0 {
            pq_pool.turnstile_window_bps = 1000; // 10% rolling window circuit breaker
        }
        tracing::warn!(
            chain_id = %chain_id,
            "PENUMBRA MAINNET LOCKDOWN ACTIVE: Qrom128 mandatory, public privileged mints blocked, devnet routes disabled, 10% turnstile breaker enabled"
        );
    }
    for &(_, denom, cap) in TURNSTILE_ASSETS {
        pq_pool.set_turnstile_cap(asset_id_from_denom(denom), cap);
    }

    let (v1_tx_sender, mut v1_tx_rx) =
        mpsc::unbounded_channel::<(Vec<u8>, Option<oneshot::Sender<Result<(), String>>>)>();
    let v1_tx_sender_http = v1_tx_sender.clone();
    let (pq_tx_sender, mut pq_tx_rx) = mpsc::unbounded_channel::<PendingPqTx>();
    let (faucet_sender, mut faucet_rx) = mpsc::unbounded_channel::<PendingFaucetMint>();
    let (ibc_relay_sender, mut ibc_relay_rx) = mpsc::unbounded_channel::<PendingIbcRelay>();
    let (dex_mm_close_sender, mut dex_mm_close_rx) = mpsc::unbounded_channel::<PendingDexMmClose>();

    let proxy_state = Arc::new(RwLock::new(SharedProxyState {
        chain_id: chain_id.clone(),
        latest_height: current_height,
        blocks: BTreeMap::new(),
        tx_index: HashMap::new(),
    }));
    let simplex_proxy = SimplexProxy {
        inner: proxy_state.clone(),
        tx_submit: v1_tx_sender,
    };

    let total_vp: u64 = default_stakes.iter().sum();
    let security_budget = EscrowSecurityBudget::default_devnet(total_vp.saturating_mul(100));

    // Seed unified On-Chain Asset Registry (Canonical core assets + TokenFactory launches)!
    let mut registry = OnChainRegistry::with_canonical_genesis(&chain_id);

    let mut launchpad = TokenLaunchpad::new();
    let mut initial_tape = Vec::new();
    let mut next_tape_id = 0u64;
    let boot_ms = now_unix_ms();
    let boot_sec = (boot_ms / 1000).max(1_700_000_000);

    if !mainnet_mode {
    // Seed 3 live sniper-proof fair-launch tokens with realistic multi-candle OHLCV slot history!
    // Helper: replay a sequence of buys/sells spaced 60s apart ending right before `boot_sec`
    let seed_candles = |lp: &mut TokenLaunchpad, token_id: &str, script: &[(bool, u64)]| {
        let len = script.len() as u64;
        for (idx, &(is_buy, amt)) in script.iter().enumerate() {
            let ts = boot_sec.saturating_sub((len - idx as u64) * 60);
            let _ = lp.execute_uniform_slot_batch_at(
                token_id,
                &[BatchOrder {
                    trader: if is_buy {
                        format!("shielded_buyer_{idx}")
                    } else {
                        format!("shielded_seller_{idx}")
                    },
                    is_buy,
                    amount_in: amt,
                }],
                (idx + 1) as u64,
                ts,
            );
        }
    };

    // Flagship 1602 VOC Permanent-Capital Joint-Stock Charter:
    // Permanent non-redeemable treasury + freely transferable shares + continuous secondary market
    // (Forwards / Covered Options / Isolated-Margin Shorts) + strict Limited Liability!
    if let Ok(voc) = launchpad.launch_token(
        TokenLaunchParams {
            name: "East Indies Trading Co.".to_string(),
            symbol: "VOC".to_string(),
            quote_asset: "USDC".to_string(),
            total_supply: 1_000_000,
            start_price_micro: 1_000, // 0.001 USDC/share
            end_price_micro: 6_000,   // 0.006 USDC/share
            curve: CurveType::Exponential,
            num_positions: 24,
            fee_bps: 50,
            charter_mode: CharterMode::PermanentCapital,
            subscription_target_quote: Some(250_000_000), // 250 USDC open subscription target
            permanent_treasury_bps: Some(7_000),          // 70% permanent treasury, 30% burned secondary LP
        },
        boot_ms.saturating_sub(24 * 60_000),
    ) {
        let _ = registry.register_token_factory_asset(
            &voc.token_id,
            &voc.asset_id,
            &voc.symbol,
            &voc.name,
            "Permanent-capital joint-stock company with transferable shares, dividends, and limited-liability secondary derivatives.",
            None,
            None,
            1,
        );
        // Initial 1602 public subscription allocations (leaves room for users to subscribe live too!)
        let _ = launchpad.subscribe_voc_ipo(&voc.token_id, "amsterdam_chamber".to_string(), 90_000_000, 1);
        let _ = launchpad.subscribe_voc_ipo(&voc.token_id, "zeeland_guild".to_string(), 55_000_000, 2);
        let _ = launchpad.subscribe_voc_ipo(&voc.token_id, "rotterdam_merchants".to_string(), 30_000_000, 3);
        // Active continuous secondary market candles
        seed_candles(
            &mut launchpad,
            &voc.token_id,
            &[
                (true, 18_000_000),
                (true, 24_000_000),
                (false, 8_000),
                (true, 32_000_000),
                (false, 12_000),
                (true, 41_000_000),
                (true, 29_000_000),
                (false, 9_500),
                (true, 38_000_000),
                (true, 45_000_000),
            ],
        );
        let voc_spot = launchpad
            .tokens
            .get(&voc.token_id)
            .map(|t| t.spot_price_micro)
            .unwrap_or(1_200);
        // Seed live 1609 secondary-market derivatives (strictly isolated collateral / limited liability)
        let _ = launchpad.open_derivative(
            &voc.token_id,
            DerivativeKind::CoveredCall,
            "amsterdam_desk".to_string(),
            15_000,
            (voc_spot.saturating_mul(110) / 100).max(1),
            15_000u64.saturating_mul((voc_spot.saturating_mul(110) / 100).max(1)),
            600,
            10,
        );
        let _ = launchpad.open_derivative(
            &voc.token_id,
            DerivativeKind::ShortSale,
            "le_maire_syndicate".to_string(),
            12_000,
            voc_spot,
            12_000u64.saturating_mul(voc_spot).saturating_mul(3) / 2,
            450,
            11,
        );
        let _ = launchpad.open_derivative(
            &voc.token_id,
            DerivativeKind::ForwardLong,
            "batavia_traders".to_string(),
            20_000,
            voc_spot,
            20_000u64.saturating_mul(voc_spot) / 2,
            500,
            12,
        );
        // Seed a governance Dividend Declaration proposal (keeps principal capital permanently in treasury!)
        let _ = launchpad.create_proposal(
            &voc.token_id,
            "Declare Q1 Voyage Profit Dividend (25 USDC)".to_string(),
            "Distribute 25 USDC trading profits pro-rata across transferable shares while keeping permanent capital principal untouched.".to_string(),
            GovernanceAction::DeclareDividend {
                quote_amount: 25_000_000,
            },
        );
        // Allocate portion of $VOC permanent treasury into co-owned hard assets (Bitcoin, Gold, S&P 500)
        let _ = launchpad.allocate_treasury_asset(&voc.token_id, "BTC.test", 40_000_000);
        let _ = launchpad.allocate_treasury_asset(&voc.token_id, "tGOLD", 25_000_000);
        let _ = launchpad.allocate_treasury_asset(&voc.token_id, "tSPY", 20_000_000);
        // Pre-attach a Delaware DAO LLC statutory wrapper onto flagship $VOC so users see a wrapped Syndicate
        let _ = launchpad.attest_legal_entity(
            &voc.token_id,
            "Delaware DAO LLC (§ 18-1101)".to_string(),
            "East Indies Trading Co. LLC".to_string(),
            "DE-7492018".to_string(),
            "wilmington-dao-agents".to_string(),
            None,
            1,
        );
    }

    // Co-Ownership Hard Asset & Equity Syndicate ($HARD): pools capital to co-own Bitcoin, NVDA, S&P 500 & Gold
    if let Ok(hard) = launchpad.launch_token(
        TokenLaunchParams {
            name: "Hard Asset & Equity Syndicate".to_string(),
            symbol: "HARD".to_string(),
            quote_asset: "USDC".to_string(),
            total_supply: 1_000_000,
            start_price_micro: 1_000,
            end_price_micro: 5_000,
            curve: CurveType::Exponential,
            num_positions: 24,
            fee_bps: 40,
            charter_mode: CharterMode::PermanentCapital,
            subscription_target_quote: Some(400_000_000), // 400 USDC target
            permanent_treasury_bps: Some(8_000),          // 80% permanent asset treasury, 20% secondary LP
        },
        boot_ms.saturating_sub(23 * 60_000),
    ) {
        let _ = registry.register_token_factory_asset(
            &hard.token_id,
            &hard.asset_id,
            &hard.symbol,
            &hard.name,
            "Co-owned permanent-capital portfolio holding Bitcoin, tokenized NVIDIA, S&P 500, and Gold.",
            None,
            None,
            1,
        );
        let _ = launchpad.subscribe_voc_ipo(&hard.token_id, "zurich_desk".to_string(), 180_000_000, 1);
        let _ = launchpad.subscribe_voc_ipo(&hard.token_id, "singapore_coop".to_string(), 140_000_000, 2);
        let _ = launchpad.allocate_treasury_asset(&hard.token_id, "BTC.test", 100_000_000);
        let _ = launchpad.allocate_treasury_asset(&hard.token_id, "tNVDA", 65_000_000);
        let _ = launchpad.allocate_treasury_asset(&hard.token_id, "tSPY", 45_000_000);
        let _ = launchpad.allocate_treasury_asset(&hard.token_id, "tGOLD", 25_000_000);
        seed_candles(
            &mut launchpad,
            &hard.token_id,
            &[
                (true, 16_000_000),
                (true, 22_000_000),
                (false, 6_000),
                (true, 28_000_000),
                (true, 34_000_000),
                (false, 8_000),
                (true, 39_000_000),
            ],
        );
        let _ = launchpad.create_proposal(
            &hard.token_id,
            "Acquire +15 USDC of Tokenized Apple (tAAPL)".to_string(),
            "Diversify co-owned treasury portfolio into tokenized Apple equity from cash reserve.".to_string(),
            GovernanceAction::AllocateTreasuryAsset {
                asset_symbol: "tAAPL".to_string(),
                quote_amount: 15_000_000,
            },
        );
    }

    // Second flagship Syndicate: Open Prover Cooperative ($COMPUTE) — permanent-capital compute syndicate
    if let Ok(comp) = launchpad.launch_token(
        TokenLaunchParams {
            name: "Open Prover Cooperative".to_string(),
            symbol: "COMPUTE".to_string(),
            quote_asset: "USDC".to_string(),
            total_supply: 2_000_000,
            start_price_micro: 500, // 0.0005 USDC/share
            end_price_micro: 3_000, // 0.0030 USDC/share
            curve: CurveType::Linear,
            num_positions: 24,
            fee_bps: 50,
            charter_mode: CharterMode::PermanentCapital,
            subscription_target_quote: Some(150_000_000), // 150 USDC target
            permanent_treasury_bps: Some(7_500),          // 75% permanent treasury, 25% secondary LP
        },
        boot_ms.saturating_sub(22 * 60_000),
    ) {
        let _ = registry.register_token_factory_asset(
            &comp.token_id,
            &comp.asset_id,
            &comp.symbol,
            &comp.name,
            "Co-operatively owned GPU proving syndicate sharing API revenue via dividends.",
            None,
            None,
            1,
        );
        let _ = launchpad.subscribe_voc_ipo(&comp.token_id, "helsinki_datacenter".to_string(), 65_000_000, 2);
        let _ = launchpad.subscribe_voc_ipo(&comp.token_id, "bangkok_operators".to_string(), 45_000_000, 3);
        let _ = launchpad.allocate_treasury_asset(&comp.token_id, "tNVDA", 35_000_000);
        let _ = launchpad.allocate_treasury_asset(&comp.token_id, "BTC.test", 20_000_000);
        seed_candles(
            &mut launchpad,
            &comp.token_id,
            &[
                (true, 12_000_000),
                (true, 16_000_000),
                (false, 9_000),
                (true, 22_000_000),
                (true, 19_000_000),
                (false, 7_000),
                (true, 27_000_000),
            ],
        );
        let comp_spot = launchpad
            .tokens
            .get(&comp.token_id)
            .map(|t| t.spot_price_micro)
            .unwrap_or(650);
        let _ = launchpad.open_derivative(
            &comp.token_id,
            DerivativeKind::CashSecuredPut,
            "nordic_desk".to_string(),
            20_000,
            (comp_spot.saturating_mul(92) / 100).max(1),
            20_000u64.saturating_mul((comp_spot.saturating_mul(92) / 100).max(1)),
            500,
            12,
        );
        let _ = launchpad.create_proposal(
            &comp.token_id,
            "Expand Bangkok GPU Rack #2 (Escrow Milestone)".to_string(),
            "Fund hardware operator via 2-of-3 validator-arbitrated milestone escrow.".to_string(),
            GovernanceAction::FundNestedEscrowMilestone {
                recipient_label: "bkk-gpu-rack-operator".to_string(),
                quote_amount: 15_000_000,
            },
        );
    }

    if let Ok(zpoker) = launchpad.launch_token(
        TokenLaunchParams {
            name: "Poker Guild".to_string(),
            symbol: "POKER".to_string(),
            quote_asset: "TAZ".to_string(),
            total_supply: 1_000_000,
            start_price_micro: 100,
            end_price_micro: 1_200,
            curve: CurveType::Exponential,
            num_positions: 24,
            fee_bps: 100,
            charter_mode: CharterMode::BondingCurve,
            subscription_target_quote: None,
            permanent_treasury_bps: None,
        },
        boot_ms.saturating_sub(20 * 60_000),
    ) {
        let _ = registry.register_token_factory_asset(
            &zpoker.token_id,
            &zpoker.asset_id,
            &zpoker.symbol,
            &zpoker.name,
            "Mental poker guild backed by Penumbra 2-of-3 nested Zcash escrow.",
            None,
            None,
            1,
        );
        seed_candles(
            &mut launchpad,
            &zpoker.token_id,
            &[
                (true, 6_000_000),
                (true, 9_500_000),
                (false, 22_000),
                (true, 14_000_000),
                (true, 11_000_000),
                (false, 30_000),
                (true, 18_000_000),
                (true, 8_000_000),
                (false, 25_000),
                (true, 22_000_000),
                (true, 15_000_000),
                (false, 20_000),
                (true, 26_000_000),
                (true, 19_000_000),
                (false, 18_000),
                (true, 31_000_000),
            ],
        );
        let _ = launchpad.create_proposal(
            &zpoker.token_id,
            "Fund zk.poker Tournament Escrow Prize Pool".to_string(),
            "Allocate 0.10 TAZ from keyless treasury into a 2-of-3 Penumbra nested escrow prize pool.".to_string(),
            GovernanceAction::FundNestedEscrowMilestone {
                recipient_label: "zk.poker Sunday Main Event".to_string(),
                quote_amount: 100_000,
            },
        );
    }
    if let Ok(shield) = launchpad.launch_token(
        TokenLaunchParams {
            name: "Autonomous Agents".to_string(),
            symbol: "AGENT".to_string(),
            quote_asset: "UM".to_string(),
            total_supply: 5_000_000,
            start_price_micro: 50,
            end_price_micro: 500,
            curve: CurveType::Linear,
            num_positions: 24,
            fee_bps: 100,
            charter_mode: CharterMode::BondingCurve,
            subscription_target_quote: None,
            permanent_treasury_bps: None,
        },
        boot_ms.saturating_sub(18 * 60_000),
    ) {
        let _ = registry.register_token_factory_asset(
            &shield.token_id,
            &shield.asset_id,
            &shield.symbol,
            &shield.name,
            "Autonomous agents funded by a programmatic shareholder-governed treasury.",
            None,
            None,
            1,
        );
        seed_candles(
            &mut launchpad,
            &shield.token_id,
            &[
                (true, 15_000_000),
                (true, 22_000_000),
                (true, 18_000_000),
                (false, 120_000),
                (true, 35_000_000),
                (false, 95_000),
                (true, 40_000_000),
                (true, 28_000_000),
                (false, 110_000),
                (true, 45_000_000),
                (true, 50_000_000),
                (false, 80_000),
                (true, 62_000_000),
                (true, 55_000_000),
            ],
        );
    }
    if let Ok(fomo) = launchpad.launch_token(
        TokenLaunchParams {
            name: "FOMO Family".to_string(),
            symbol: "FOMO".to_string(),
            quote_asset: "BTC.test".to_string(),
            total_supply: 1_000_000,
            start_price_micro: 20,
            end_price_micro: 300,
            curve: CurveType::Exponential,
            num_positions: 24,
            fee_bps: 100,
            charter_mode: CharterMode::BondingCurve,
            subscription_target_quote: None,
            permanent_treasury_bps: None,
        },
        boot_ms.saturating_sub(16 * 60_000),
    ) {
        let _ = registry.register_token_factory_asset(
            &fomo.token_id,
            &fomo.asset_id,
            &fomo.symbol,
            &fomo.name,
            "Zero-sniper Bitcoin-backed fair-launch community coin on Penumbra v2.",
            None,
            None,
            1,
        );
        seed_candles(
            &mut launchpad,
            &fomo.token_id,
            &[
                (true, 1_500_000),
                (true, 2_200_000),
                (false, 35_000),
                (true, 3_400_000),
                (true, 4_100_000),
                (false, 40_000),
                (true, 5_500_000),
                (true, 6_800_000),
                (false, 30_000),
                (true, 8_200_000),
                (true, 9_500_000),
                (true, 11_000_000),
            ],
        );
    }

    // Seed 1 organic DEX market-maker bid LP right below spot on each coin to demonstrate
    // that DEX market-making coexists with burned bonding-curve LPs from block 0!
    let mm_seeds: Vec<(String, u64)> = launchpad
        .tokens
        .values()
        .map(|t| (t.token_id.clone(), t.spot_price_micro))
        .collect();
    for (tid, spot) in mm_seeds {
        let mm_bid_price = (spot.saturating_mul(95) / 100).max(1);
        let _ = launchpad.add_market_maker_lp(&tid, "rotko-mm-lp".to_string(), mm_bid_price, 0, 8_000_000);
    }

    // Seed initial chain tape from the live seeded coins so the tape shows real on-chain history immediately!
    for tok in launchpad.tokens.values() {
        if let Some(last) = tok.recent_fills.first() {
            next_tape_id += 1;
            initial_tape.push(ChainTapeEvent {
                id: next_tape_id,
                height: last.slot_height,
                timestamp_sec: last.timestamp_sec,
                kind: if last.is_buy { "buy" } else { "sell" }.to_string(),
                symbol: tok.symbol.clone(),
                quote_asset: tok.quote_asset.clone(),
                summary: format!(
                    "{:.2} {} -> {} ${}",
                    last.amount_in as f64 / 1_000_000.0,
                    tok.quote_asset,
                    last.amount_out,
                    tok.symbol
                ),
                token_id: Some(tok.token_id.clone()),
            });
        }
    }
    }

    let evm_qmdb_dir = data_dir.join("evm_qmdb");
    let evm_qmdb = penumbra_consensus_simplex::QmdbStore::open(&evm_qmdb_dir)
        .map_err(|e| anyhow!("open evm qmdb: {e}"))?;
    let evm_withdrawals_path = data_dir.join("evm_withdrawals.json");
    let restored_evm_withdrawals: Vec<EvmWithdrawReceiptDto> =
        std::fs::read_to_string(&evm_withdrawals_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
    let restored_evm_next_seq: u64 = evm_qmdb
        .get(b"ibcv2/meta/next_seq")
        .and_then(|v| v.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(1)
        .max(
            restored_evm_withdrawals
                .iter()
                .map(|w| w.sequence.saturating_add(1))
                .max()
                .unwrap_or(1),
        );

    // Restore or seed stake-weighted 67-of-100 ZODA-VSS Encrypted Marketplace!
    let market_state_path = data_dir.join("marketplace_state.postcard");
    let market_vss_cfg = ZodaConfig {
        k: stake_allocation.threshold as usize,
        n: stake_allocation.total_shares as usize,
    };
    let marketplace = match std::fs::read(&market_state_path)
        .ok()
        .and_then(|bytes| postcard::from_bytes::<EncryptedMarketplace>(&bytes).ok())
    {
        Some(restored) => {
            tracing::info!(
                path = %market_state_path.display(),
                listings = restored.list_public().len(),
                "restored persisted stake-weighted 67-of-100 marketplace state from disk"
            );
            restored
        }
        None => {
            let voc_tid = launchpad
                .tokens
                .values()
                .find(|t| t.symbol == "VOC")
                .map(|t| t.token_id.clone());
            let compute_tid = launchpad
                .tokens
                .values()
                .find(|t| t.symbol == "COMPUTE")
                .map(|t| t.token_id.clone());
            let zpoker_tid = launchpad
                .tokens
                .values()
                .find(|t| t.symbol == "POKER")
                .map(|t| t.token_id.clone());
            let mut m = EncryptedMarketplace::new(market_vss_cfg);
            if let Some(ref tid) = voc_tid {
                m.bind_guild_syndicate_token("VOC", tid.clone());
            }
            if let Some(ref tid) = compute_tid {
                m.bind_guild_syndicate_token("COMPUTE", tid.clone());
            }
            let _ = m.create_listing(
                CreateListingParams {
                    title: "Delaware DAO LLC Formation + 1-Yr Registered Agent".to_string(),
                    description: "Wilmington, DE registered agent & filing specialist. Forms a Delaware LLC under § 18-1101 referencing your Penumbra Launchpad coin, keyless treasury vault, and shielded shareholder votes. Includes Certificate of Formation + EIN filing packet.".to_string(),
                    category: "Legal / Entity Formation".to_string(),
                    seller_label: "wilmington-dao-agents".to_string(),
                    price_micro: 490_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 600_000_000, // auto-swapped to 1,200 UM slashable bond!
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(72),
                    expected_payload_hash: None,
                    syndicate_token_id: None,
                    quantity_total: 100,
                    secret_payload: "DE-AGENT=Wilmington DAO Agents LLC (1209 Orange St, Wilmington, DE 19801) | INTAKE_TOKEN=DE-181101-8842 | SIGNAL=https://intake.wilmingtondao.example/de8842 | FILE_EST=24h".to_string(),
                },
                boot_ms.saturating_sub(18 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "Delaware Corporate Counsel — § 18-1101 DAO Operating Agreement".to_string(),
                    description: "Licensed Delaware corporate attorney offering fixed-fee drafting & review of a custom DAO LLC Operating Agreement binding permanent capital, non-redeemable treasury rules, and limited-liability share transfers.".to_string(),
                    category: "Legal / Entity Formation".to_string(),
                    seller_label: "brandywine-counsel-de".to_string(),
                    price_micro: 350_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 500_000_000,
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(72),
                    expected_payload_hash: None,
                    syndicate_token_id: None,
                    quantity_total: 50,
                    secret_payload: "COUNSEL=Brandywine Corporate Counsel (DE Bar #64102) | ENGAGEMENT_KEY=DE-OA-3921 | MATRIX=@counsel:brandywine.example".to_string(),
                },
                boot_ms.saturating_sub(17 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "Wyoming DUNA / DAO LLC Filing + Registered Agent".to_string(),
                    description: "Cheyenne, WY statutory specialist for Wyoming DUNA (W.S. § 17-32) and DAO LLC (W.S. § 17-31) wrappers with member limited liability and federal tax-clarity filing.".to_string(),
                    category: "Legal / Entity Formation".to_string(),
                    seller_label: "cheyenne-duna-desk".to_string(),
                    price_micro: 390_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 500_000_000,
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(72),
                    expected_payload_hash: None,
                    syndicate_token_id: None,
                    quantity_total: 75,
                    secret_payload: "WY-AGENT=Cheyenne DUNA Desk (1712 Pioneer Ave, Cheyenne, WY) | DUNA_INTAKE=WY-1732-5519 | CONTACT=https://desk.wyoduna.example/5519".to_string(),
                },
                boot_ms.saturating_sub(16 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "Marshall Islands DAO LLC (MIDAO) Formation & Agent".to_string(),
                    description: "Borderless non-profit or for-profit DAO LLC under Marshall Islands statute with explicit recognition of on-chain governance and zero US nexus required.".to_string(),
                    category: "Legal / Entity Formation".to_string(),
                    seller_label: "majuro-midao-agents".to_string(),
                    price_micro: 650_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 750_000_000,
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(72),
                    expected_payload_hash: None,
                    syndicate_token_id: None,
                    quantity_total: 40,
                    secret_payload: "MH-AGENT=Majuro MIDAO Filing Desk | REF=MIDAO-2026-4410 | PORTAL=https://midao-intake.example/4410".to_string(),
                },
                boot_ms.saturating_sub(15 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "GPU Prover Cluster · 30-Day API Pass".to_string(),
                    description: "Dedicated high-speed proving endpoint and API credentials delivered instantly upon purchase. 100% P2P net revenue flows to $COMPUTE syndicate treasury (0% escrow fee).".to_string(),
                    category: "Software / Keys".to_string(),
                    seller_label: "open-prover-coop".to_string(),
                    price_micro: 45_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 100_000_000,
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(24),
                    expected_payload_hash: None,
                    syndicate_token_id: compute_tid,
                    quantity_total: 25,
                    secret_payload: "DEMO-API-KEY=pk_demo_9f8a44c1d2e7 | QUOTA=50000_proofs (sample encrypted payload)".to_string(),
                },
                boot_ms.saturating_sub(15 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "East Indies Trade Route & Liquidity Intelligence · Q1".to_string(),
                    description: "Encrypted maritime & cross-chain arbitrage intelligence report published by $VOC. 100% P2P net proceeds flow straight into $VOC permanent treasury.".to_string(),
                    category: "Research / Data".to_string(),
                    seller_label: "voc-research-chamber".to_string(),
                    price_micro: 35_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 120_000_000,
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(24),
                    expected_payload_hash: None,
                    syndicate_token_id: voc_tid.clone(),
                    quantity_total: 40,
                    secret_payload: "VOC-Q1-DISPATCH=https://archive.syndicate.org/q1-alpha | KEY=batavia-1602-spice-991a".to_string(),
                },
                boot_ms.saturating_sub(14 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "Batavia Sovereign Hardware Key Voucher".to_string(),
                    description: "Redeemable encrypted shipping voucher for air-gapped signing hardware. Bisq-style double bond returned 100% on P2P confirmation; proceeds compound inside $VOC treasury.".to_string(),
                    category: "Hardware / Vouchers".to_string(),
                    seller_label: "voc-logistics".to_string(),
                    price_micro: 85_000_000,
                    quote_asset: "USDC".to_string(),
                    seller_bond_micro: 150_000_000,
                    bond_asset: Some("USDC".to_string()),
                    buyer_bond_micro: 15_000_000,
                    inspection_hours: Some(336),
                    expected_payload_hash: None,
                    syndicate_token_id: voc_tid,
                    quantity_total: 15,
                    secret_payload: "VOUCHER=VOC-HW-7741-BKK | FULFILLMENT_TOKEN=sh_9c841f02a3b8".to_string(),
                },
                boot_ms.saturating_sub(12 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "ZK Poker Sunday High-Roller Table Invite".to_string(),
                    description: "Private seat voucher and room invite for the Sunday high-roller tournament.".to_string(),
                    category: "Access / Tickets".to_string(),
                    seller_label: "zk-poker-guild".to_string(),
                    price_micro: 1_500_000,
                    quote_asset: "TAZ".to_string(),
                    seller_bond_micro: 5_000_000,
                    bond_asset: Some("TAZ".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(24),
                    expected_payload_hash: None,
                    syndicate_token_id: zpoker_tid,
                    quantity_total: 12,
                    secret_payload: "ROOM=zkpoker-sunday-042 | SEAT_TICKET=ZKP-9921-ALPHA | RELAY=wss://relay.zafu.pro/room/zkp042".to_string(),
                },
                boot_ms.saturating_sub(10 * 60_000),
            );
            let _ = m.create_listing(
                CreateListingParams {
                    title: "DEX Market-Making & Liquidity Dataset".to_string(),
                    description: "Quantitative research report and historical batch-auction spread models.".to_string(),
                    category: "Research / Data".to_string(),
                    seller_label: "shielded-quant".to_string(),
                    price_micro: 120_000_000,
                    quote_asset: "UM".to_string(),
                    seller_bond_micro: 250_000_000,
                    bond_asset: Some("UM".to_string()),
                    buyer_bond_micro: 0,
                    inspection_hours: Some(24),
                    expected_payload_hash: None,
                    syndicate_token_id: None,
                    quantity_total: 50,
                    secret_payload: "REPORT_URI=ipfs://bafybeigpenumbra2quant2026 | DECRYPT_PASS=alpha-7741 | CHECKSUM=sha256:8c3f91a".to_string(),
                },
                boot_ms.saturating_sub(5 * 60_000),
            );
            m
        }
    };

    // Seed Ligerito-verified Shielded Isolated-Margin Perpetuals engine (core DEX + Syndicate coins)
    let mut perps = ShieldedPerpEngine::new();
    for tok in launchpad.tokens.values() {
        if tok.charter_mode == CharterMode::PermanentCapital {
            let mid = format!("{}-{}", tok.symbol, tok.quote_asset);
            perps.register_market(
                &mid,
                &tok.symbol,
                &tok.quote_asset,
                tok.spot_price_micro,
                5,
                Some(tok.token_id.clone()),
            );
        }
    }

    // Register 100% Solvent Lending Orderbook + Spot Margin markets & Validator Loop-Staking gauges.
    // ZERO hardcoded fake lender offers or phantom LP depth — liquidity comes ONLY from real users!
    let mut margin = LendingMarginEngine::new();
    for tok in launchpad.tokens.values() {
        if tok.charter_mode == CharterMode::PermanentCapital {
            let mid = format!("{}-{}", tok.symbol, tok.quote_asset);
            margin.register_spot_market(
                &mid,
                &tok.symbol,
                &tok.quote_asset,
                tok.spot_price_micro,
                3.0,
                Some(tok.token_id.clone()),
            );
        }
    }

    // Register 5 Active Validators for Per-Validator Loop-Staking (`delUM_v / UM`) with 0 fake exit LP.
    let validator_specs: &[(&str, &str, u64, u32, u32, u32)] = &[
        ("rotko", "Rotko Networks", 1_064_000, 300, 800, 9_995),
        ("radiant", "Radiant Commons", 1_058_000, 400, 1_000, 9_990),
        ("zurich", "Zurich Relay", 1_052_000, 500, 1_000, 9_980),
        ("nordic", "Nordic Provers", 1_049_000, 450, 900, 9_985),
        ("tokyo", "Tokyo Liquidity", 1_044_000, 600, 1_000, 9_970),
    ];
    let mut tournament = PqLiquidityTournamentEngine::new();
    for &(slug, vname, rate, comm, cap, uptime) in validator_specs {
        margin.register_validator_loop_market(slug, vname, rate, 1_120, comm, cap, uptime, 0);
        let del_sym = format!("delUM_{slug}");
        tournament.register_gauge(&del_sym, &format!("{vname} ({del_sym}/UM)"), true, Some(slug.to_string()));
    }
    // Zero fake seeded LQT votes or fake LP providers — tournament tallies ONLY real on-chain
    // PqTransaction LqtVote proofs and real DexPositionOpen fills!

    // Seed tiered ownership-encrypted channels for flagship Syndicates ($VOC & $COMPUTE)
    let mut chat = TieredSyndicateChat::new();
    if let Some(voc_id) = launchpad
        .tokens
        .values()
        .find(|t| t.symbol == "VOC")
        .map(|t| t.token_id.clone())
    {
        let _ = chat.send_message(
            &voc_id,
            "visitor_desk".to_string(),
            0,
            0,
            "Welcome to #VOC — open subscription is live at 0.001 USDC/share. Anyone can read public posts; verify stake to unlock higher tiers in this same room.".to_string(),
            boot_ms.saturating_sub(12 * 60_000),
        );
        let _ = chat.send_message(
            &voc_id,
            "zeeland_holder".to_string(),
            10,
            1,
            "Subscribed 20 USDC into the charter. Tight spread on the secondary book right now.".to_string(),
            boot_ms.saturating_sub(9 * 60_000),
        );
        let _ = chat.send_message(
            &voc_id,
            "amsterdam_desk".to_string(),
            10,
            10,
            "[Members ≥ 0.1%] Q1 storefront hardware voucher batch is 60% filled — net proceeds already compounding in the permanent treasury.".to_string(),
            boot_ms.saturating_sub(6 * 60_000),
        );
        let _ = chat.send_message(
            &voc_id,
            "rotterdam_council".to_string(),
            100,
            100,
            "[Council ≥ 1%] Proposing a 25 USDC quarterly profit dividend after Delaware § 18-1101 annual filing completes. Principal remains untouched.".to_string(),
            boot_ms.saturating_sub(3 * 60_000),
        );
        let _ = chat.send_message(
            &voc_id,
            "batavia_anchor".to_string(),
            500,
            500,
            "[Anchor ≥ 5%] Negotiating dedicated liquidity desk terms and cross-venue market-making mandate for Q2 expansion.".to_string(),
            boot_ms.saturating_sub(60_000),
        );
    }
    if let Some(comp_id) = launchpad
        .tokens
        .values()
        .find(|t| t.symbol == "COMPUTE")
        .map(|t| t.token_id.clone())
    {
        let _ = chat.send_message(
            &comp_id,
            "ops_public".to_string(),
            0,
            0,
            "Welcome to #COMPUTE — Open Prover Cooperative. GPU Prover API passes are live in the Storefront tab.".to_string(),
            boot_ms.saturating_sub(8 * 60_000),
        );
        let _ = chat.send_message(
            &comp_id,
            "bangkok_rack".to_string(),
            10,
            10,
            "[Members ≥ 0.1%] Bangkok Rack #2 quotes locked at 14.8k USDC; milestone escrow proposal is open for vote.".to_string(),
            boot_ms.saturating_sub(4 * 60_000),
        );
        let _ = chat.send_message(
            &comp_id,
            "helsinki_anchor".to_string(),
            100,
            100,
            "[Council ≥ 1%] Ready to hire Wilmington Delaware agent from the Legal tab once Rack #2 vote clears.".to_string(),
            boot_ms.saturating_sub(2 * 60_000),
        );
    }

    let tm_checkpoint_path = data_dir.join("simplex_ibc_checkpoint.json");
    let mut tm_bridge = if let Ok(key_file) = std::env::var("PENUMBRA_VALIDATOR_KEYS_FILE") {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&key_file)
                .with_context(|| format!("stat PENUMBRA_VALIDATOR_KEYS_FILE {key_file}"))?
                .permissions()
                .mode();
            if (mode & 0o077) != 0 {
                anyhow::bail!(
                    "PENUMBRA_VALIDATOR_KEYS_FILE {key_file} has insecure permissions {:04o}; expected 0600",
                    mode & 0o777
                );
            }
        }
        let raw = zeroize::Zeroizing::new(
            std::fs::read_to_string(&key_file)
                .with_context(|| format!("read PENUMBRA_VALIDATOR_KEYS_FILE {key_file}"))?,
        );
        #[derive(serde::Deserialize)]
        struct ValKeySpec {
            #[serde(default)]
            seed_hex: Option<String>,
            #[serde(default)]
            kms_url: Option<String>,
            #[serde(default)]
            pubkey_hex: Option<String>,
            voting_power: u64,
            name: String,
        }
        let kms_auth_token = std::env::var("PENUMBRA_KMS_RPC_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let specs: Vec<ValKeySpec> = serde_json::from_str(&raw)
            .with_context(|| format!("parse PENUMBRA_VALIDATOR_KEYS_FILE {key_file}"))?;
        let mut parsed_specs = Vec::with_capacity(specs.len());
        for s in specs {
            if let Some(kms_url) = s.kms_url.filter(|u| !u.trim().is_empty()) {
                let pk_hex = s.pubkey_hex.ok_or_else(|| {
                    anyhow!("validator {} specifies kms_url without pubkey_hex", s.name)
                })?;
                let b = hex::decode(pk_hex.trim())
                    .with_context(|| format!("decode pubkey_hex for {}", s.name))?;
                let pubkey_bytes: [u8; 32] = b
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("validator pubkey_hex must be 32 bytes for {}", s.name))?;
                parsed_specs.push(ValidatorKeySpec::RemoteKms {
                    pubkey_bytes,
                    kms_url,
                    auth_token: kms_auth_token.clone(),
                    voting_power: s.voting_power,
                    name: s.name,
                });
            } else if let Some(seed_hex) = s.seed_hex {
                let seed_hex_z = zeroize::Zeroizing::new(seed_hex);
                let b = zeroize::Zeroizing::new(
                    hex::decode(seed_hex_z.trim())
                        .with_context(|| format!("decode seed_hex for {}", s.name))?,
                );
                let seed = zeroize::Zeroizing::new(
                    <[u8; 32]>::try_from(b.as_slice())
                        .map_err(|_| anyhow!("validator seed_hex must be 32 bytes for {}", s.name))?,
                );
                parsed_specs.push(ValidatorKeySpec::LocalSeed {
                    seed: *seed,
                    voting_power: s.voting_power,
                    name: s.name,
                });
            } else {
                anyhow::bail!(
                    "validator {} must specify either seed_hex or (kms_url + pubkey_hex)",
                    s.name
                );
            }
        }
        SimplexTendermintBridge::from_validator_specs(&chain_id, parsed_specs)?
    } else if mainnet_mode && observer_opts.is_none() {
        anyhow::bail!(
            "mainnet lockdown mode is active for chain_id={chain_id} but PENUMBRA_VALIDATOR_KEYS_FILE is not set; refusing to boot with deterministic devnet validator keys (pass --unsafe-devnet for local devnet only)"
        );
    } else {
        SimplexTendermintBridge::new(&chain_id, validators)?
    };
    if let Ok(true) = tm_bridge.load_checkpoint(&tm_checkpoint_path) {
        tracing::info!(path = %tm_checkpoint_path.display(), "restored 07-tendermint IBC continuity checkpoint");
    }
    let encrypted_notes_path = data_dir.join("pq_encrypted_notes.json");
    let encrypted_notes_write_lock = Arc::new(Mutex::new(()));
    let rollup_exec_proofs_path = data_dir.join("rollup_exec_proofs.json");
    let rollup_exec_proofs_write_lock = Arc::new(Mutex::new(()));
    let restored_rollup_exec_proofs = load_rollup_exec_proofs(&rollup_exec_proofs_path)?;
    let restored_encrypted_notes: Vec<PqEncryptedNoteEntry> = std::fs::read_to_string(&encrypted_notes_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let init_snap = storage.latest_snapshot();
    let initial_app_version = crate::migrate::simplex_upgrade::read_app_version(&init_snap).await;
    let initial_next_upgrade_height =
        crate::migrate::simplex_upgrade::read_next_upgrade_height(&init_snap).await;
    let pq_bridge = Arc::new(Mutex::new(PqBridgeState {
        pool: pq_pool,
        zcash_frost,
        bitcoin_frost,
        stake_allocation,
        security_budget,
        proxy_registry,
        proxy_signers,
        proxy_view: 0,
        zec_rooms: BTreeMap::new(),
        btc_rooms: BTreeMap::new(),
        room_records: BTreeMap::new(),
        seen_escrow_deposits: std::collections::HashSet::new(),
        deposits: Vec::new(),
        withdrawals: Vec::new(),
        evm_qmdb,
        evm_withdrawals_path,
        epoch_rotation_proofs: restored_epoch_rotation_proofs,
        seen_evm_deposits: std::collections::HashSet::new(),
        evm_deposits: Vec::new(),
        evm_withdrawals: restored_evm_withdrawals,
        evm_next_seq: restored_evm_next_seq,
        migration_receipts: Vec::new(),
        migration_seq: 0,
        migration_mints: restored_migration_mints,
        launchpad,
        perps,
        margin,
        tournament,
        chat,
        market_state_path,
        marketplace,
        order_escrows: BTreeMap::new(),
        linked_escrows: std::collections::HashSet::new(),
        margin_offer_links: BTreeMap::new(),
        linked_loan_offers: std::collections::HashSet::new(),
        margin_pos_links: BTreeMap::new(),
        linked_margin_positions: std::collections::HashSet::new(),
        syndicate_treasury_accounted: BTreeMap::new(),
        registry,
        chain_tape: initial_tape,
        next_tape_id,
        custody_info,
        zoda_cfg,
        height: current_height,
        view: restored_last_view,
        slot_ms,
        empty_block_interval_ms: if replicated_driver.is_some() { 0 } else { empty_block_interval_ms },
        nullified_slots: 0,
        last_app_hash,
        last_block_time_ms: now_unix_ms(),
        last_block_tx_count: 0,
        last_zoda_root: [0u8; 32],
        last_notarize_bytes: 0,
        last_finalize_bytes: 0,
        last_block_ms: 0.0,
        da_blocks: Vec::new(),
        tm_bridge,
        pq_state_path: pq_state_path.clone(),
        encrypted_notes_path: encrypted_notes_path.clone(),
        da_pins_dir: da_pins_dir.clone(),
        da_stored_bytes: initial_da_stored_bytes,
        da_uploads_in_flight: std::collections::HashSet::new(),
        consensus_faults: Vec::new(),
        ibc_relayed_msgs: 0,
        encrypted_notes: restored_encrypted_notes,
        encrypted_notes_dirty: false,
        encrypted_notes_write_lock: encrypted_notes_write_lock.clone(),
        rollup_exec_proofs_path: rollup_exec_proofs_path.clone(),
        rollup_exec_proofs_dirty: false,
        rollup_exec_proofs_write_lock: rollup_exec_proofs_write_lock.clone(),
        rollup_exec_proofs: restored_rollup_exec_proofs,
        app_version: initial_app_version,
        chain_halted: false,
        next_upgrade_height: initial_next_upgrade_height,
        chain_id: chain_id.clone(),
        node_role: node_role.clone(),
        genesis_unix_ms: node_genesis_unix_ms,
        nullify_timeout_ms: node_nullify_timeout_ms,
        epoch_upper_depth: node_epoch_upper_depth,
        last_header_digest: [0u8; 32],
        active_validator_entries: initial_validator_entries,
        archived_blocks: BTreeMap::new(),
        verified_blocks: 0,
        pq_dex_positions_path: data_dir.join("pq_dex_positions.json"),
        pq_dex_positions: std::fs::read_to_string(data_dir.join("pq_dex_positions.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, String>>(&s).ok())
            .map(|m| {
                m.into_iter()
                    .filter_map(|(k, v)| {
                        let kb: [u8; 32] = hex::decode(k).ok()?.try_into().ok()?;
                        let vb: [u8; 32] = hex::decode(v).ok()?.try_into().ok()?;
                        Some((kb, vb))
                    })
                    .collect()
            })
            .unwrap_or_default(),
        closed_dex_reserves_path: data_dir.join("closed_dex_reserves.json"),
        closed_dex_reserves: std::fs::read_to_string(data_dir.join("closed_dex_reserves.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        pow_faucet_challenges: HashMap::new(),
        pow_faucet_verified_total: 0,
        pow_faucet_dripped_um_micro: 0,
        gov_proposals_path: data_dir.join("gov_proposals.json"),
        gov_proposals: load_gov_proposals(&data_dir.join("gov_proposals.json")),
        gov_vote_snapshots_path: data_dir.join("gov_vote_snapshots.postcard"),
        eth_lc_path: data_dir.join("eth_light_client.json"),
        eth_lc: {
            let mut s = penumbra_consensus_simplex::eth_light_client::EthLightClientStore::load_strict(
                &data_dir.join("eth_light_client.json"),
                mainnet_mode,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mainnet_mode {
                s.policy.community_pool_spend_enabled = false;
            }
            s
        },
        bsc_lc_path: data_dir.join("bsc_light_client.json"),
        bsc_lc: {
            let mut s = penumbra_consensus_simplex::bsc_light_client::BscLightClientStore::load_strict(
                &data_dir.join("bsc_light_client.json"),
                mainnet_mode,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mainnet_mode {
                s.policy.community_pool_spend_enabled = false;
            }
            s
        },
        tempo_lc_path: data_dir.join("tempo_light_client.json"),
        tempo_lc: penumbra_consensus_simplex::tempo_light_client::TempoLightClientStore::load_strict_moderato(
            &data_dir.join("tempo_light_client.json"),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?,
        interop_turnstile_path: data_dir.join("interop_turnstile.json"),
        interop_turnstile: penumbra_consensus_simplex::interop_turnstile::InteropTurnstile::load_strict(
            &data_dir.join("interop_turnstile.json"),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?,
        base_lc_path: data_dir.join("base_light_client.json"),
        base_lc: {
            let mut s = penumbra_consensus_simplex::l2_light_client::BaseLightClientStore::load_strict(
                &data_dir.join("base_light_client.json"),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mainnet_mode {
                s.policy.community_pool_spend_enabled = false;
            }
            s
        },
        arb_lc_path: data_dir.join("arb_light_client.json"),
        arb_lc: {
            let mut s = penumbra_consensus_simplex::l2_light_client::ArbLightClientStore::load_strict(
                &data_dir.join("arb_light_client.json"),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mainnet_mode {
                s.policy.community_pool_spend_enabled = false;
            }
            s
        },
        inj_lc_path: data_dir.join("inj_light_client.json"),
        inj_lc: {
            let mut s = penumbra_consensus_simplex::cometbft_light_client::CometBftLightClientStore::load_strict(
                &data_dir.join("inj_light_client.json"),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mainnet_mode {
                s.policy.community_pool_spend_enabled = false;
            }
            s
        },
        dot_lc_path: data_dir.join("dot_light_client.json"),
        dot_lc: {
            let mut s = penumbra_consensus_simplex::polkadot_light_client::PolkadotLightClientStore::load_strict(
                &data_dir.join("dot_light_client.json"),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mainnet_mode {
                s.policy.community_pool_spend_enabled = false;
            }
            s
        },
        fast_bridge_path: data_dir.join("fast_bridge.json"),
        fast_bridge: penumbra_consensus_simplex::fast_bridge::FastBridgeStore::load_strict(
            &data_dir.join("fast_bridge.json"),
        )
        .map_err(|e| anyhow::anyhow!("load fast_bridge.json: {e}"))?,
        dex_intents_path: data_dir.join("dex_intents.json"),
        dex_intents: penumbra_consensus_simplex::intents::DexIntentStore::load_strict(
            &data_dir.join("dex_intents.json"),
        )
        .map_err(|e| anyhow::anyhow!("failed to load dex_intents (refusing unsafe boot): {e}"))?,
        dex_intent_escrow_seed: load_or_create_dex_intent_escrow_seed(
            &data_dir.join("dex_intent_escrow.key"),
        )?,
        syndicate_rollups: loaded_rollups,
    }));

    if let Ok(mut g) = pq_bridge.lock() {
        rehydrate_and_ensure_gov_vote_snapshots(&mut g, mainnet_mode, replicated_driver.is_some());
    }

    // Load persisted multi-timeframe DEX candle rollup archive and catch up from Cnidarium in background.
    let dex_candles_path = data_dir.join("dex_candles.postcard");
    let loaded_candles = DexCandleStore::load_or_new(&dex_candles_path);
    let already_indexed_height = loaded_candles.last_indexed_height;
    let loaded_candle_count = loaded_candles.total_candles();
    tracing::info!(
        path = %dex_candles_path.display(),
        last_indexed_height = already_indexed_height,
        total_candles = loaded_candle_count,
        "loaded persisted DEX candle rollup archive"
    );
    let dex_candles: Arc<RwLock<DexCandleStore>> = Arc::new(RwLock::new(loaded_candles));
    {
        let backfill_storage = storage.clone();
        let backfill_store = dex_candles.clone();
        let backfill_path = dex_candles_path.clone();
        let backfill_tip = current_height;
        tokio::spawn(async move {
            let snap = backfill_storage.latest_snapshot();
            let recs = scan_dex_executions_prefix(
                &snap,
                penumbra_sdk_dex::state_key::swap_executions(),
                backfill_tip,
                slot_ms,
                None,
                already_indexed_height,
            )
            .await;
            let (ingested, archive_bytes, total_candles, pairs_count) = {
                match backfill_store.write() {
                    Ok(mut g) => {
                        let n = g.ingest_batch(recs, backfill_tip);
                        let bytes = if n > 0 || !backfill_path.exists() {
                            g.to_archive_bytes().ok()
                        } else {
                            None
                        };
                        (n, bytes, g.total_candles(), g.pairs.len())
                    }
                    Err(_) => (0, None, 0, 0),
                }
            };
            if let Some(bytes) = archive_bytes {
                let save_path = backfill_path.clone();
                let save_res = tokio::task::spawn_blocking(move || {
                    crate::dex_candles::write_atomic_bytes(&save_path, &bytes).map(|_| bytes.len())
                })
                .await;
                if let Ok(Ok(sz)) = save_res {
                    tracing::info!(
                        ingested,
                        total_candles,
                        pairs = pairs_count,
                        archive_bytes = sz,
                        tip_height = backfill_tip,
                        "persisted DEX candle rollup archive after startup catch-up"
                    );
                }
            } else {
                tracing::info!(
                    ingested,
                    total_candles,
                    pairs = pairs_count,
                    tip_height = backfill_tip,
                    "DEX candle rollup archive already up to date"
                );
            }
        });
    }
    let driver_dex_candles = dex_candles.clone();
    let driver_dex_candles_path = dex_candles_path.clone();

    // Spawn the Simplex BFT + ZODA driver executing BOTH real App + penumbra-2 PQ pool!
    let preverify_cache = Arc::new(Mutex::new(PreverifyCache::new(PREVERIFY_CACHE_CAP)));
    let preverify_cache_for_http = preverify_cache.clone();
    let driver_preverify_cache = preverify_cache;
    // Dedicated FIFO background writer for legacy sidecar postcard snapshots (removes fsync from block reply path).
    let (sidecar_tx, mut sidecar_rx) =
        mpsc::unbounded_channel::<(Option<Vec<u8>>, Option<Vec<u8>>)>();
    let sidecar_compute_path = compute_state_path.clone();
    let sidecar_pq_path = pq_state_path.clone();
    std::thread::Builder::new()
        .name("pq-sidecar-persist".into())
        .spawn(move || {
            while let Some((compute_bytes, pool_bytes)) = sidecar_rx.blocking_recv() {
                // compute market first: a crash between writes leaves the market at least as new as the pool
                if let Some(bytes) = compute_bytes {
                    persist_pq_pool_fsync(&sidecar_compute_path, &bytes);
                }
                if let Some(bytes) = pool_bytes {
                    persist_pq_pool_fsync(&sidecar_pq_path, &bytes);
                }
            }
        })
        .expect("spawn pq-sidecar-persist thread");
    let replicated_handle_for_http = replicated_driver.as_ref().map(|(h, _)| h.clone());
    let observer_bootstrap_url_for_http =
        observer_opts.as_ref().map(|o| o.bootstrap_url.clone());
    let driver_storage = storage.clone();
    let driver_proxy = proxy_state.clone();
    let driver_bridge = pq_bridge.clone();
    let driver_chain_id = chain_id.clone();
    let observer_opts_for_task = observer_opts.clone();
    tokio::spawn(async move {
        if let Some(obs) = observer_opts_for_task {
            use base64::Engine as _;
            let base = obs.bootstrap_url.trim().trim_end_matches('/').to_string();
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new());

            // 1. Fetch bootstrap metadata & verify chain_id matches (fail-closed).
            let bootstrap_info = loop {
                let url = format!("{base}/network/bootstrap");
                match http.get(&url).send().await {
                    Ok(r) if r.status().is_success() => {
                        match read_bounded_response_bytes(r, 2 * 1024 * 1024)
                            .await
                            .and_then(|raw| {
                                serde_json::from_slice::<crate::simplex_join::NetworkBootstrapInfo>(&raw)
                                    .map_err(|e| e.to_string())
                            }) {
                            Ok(info) => {
                                if info.chain_id != driver_chain_id {
                                    tracing::error!(
                                        expected = %driver_chain_id,
                                        got = %info.chain_id,
                                        "observer bootstrap chain_id mismatch; retrying"
                                    );
                                    tokio::time::sleep(Duration::from_secs(5)).await;
                                    continue;
                                }
                                break info;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "observer failed to decode /network/bootstrap");
                            }
                        }
                    }
                    Ok(r) => {
                        tracing::warn!(status = %r.status(), "observer /network/bootstrap returned non-2xx");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, url = %url, "observer failed to reach /network/bootstrap");
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            };

            let mut pinned_bonsai: BTreeMap<usize, [u8; 40]> = BTreeMap::new();
            let mut active_ids: Vec<ValidatorIdentity> = Vec::new();
            let pinned_from_file = obs.validators_public_file.is_some();
            if let Some(p) = obs.validators_public_file.as_deref() {
                if let Ok((ids, pks)) = crate::pq::load_validators_public_bundle(p) {
                    if let Some(pks) = pks {
                        for (i, pk) in pks.into_iter().enumerate() {
                            pinned_bonsai.insert(i, pk);
                        }
                    }
                    active_ids = ids;
                }
            }
            if active_ids.is_empty() {
                for entry in &bootstrap_info.validators {
                    if let Ok(id) = entry.to_identity() {
                        if let Ok(Some(pk)) = entry.bonsai_pk() {
                            pinned_bonsai.insert(entry.index, pk);
                        }
                        active_ids.push(id);
                    }
                }
            }
            let zoda_cfg = ZodaConfig {
                k: bootstrap_info.zoda_k.max(1),
                n: bootstrap_info.zoda_n.max(active_ids.len().max(1)),
            };
            let replicated_p2p = bootstrap_info.replicated_p2p;
            let epoch_upper_depth = bootstrap_info.epoch_upper_depth;
            let views_per_epoch = (32u64) << epoch_upper_depth;
            // Fail-closed: NEVER allow unauthenticated resp.validators replacement when
            // validators-public.json is pinned OR mainnet lockdown is active.
            let allow_unauth_devnet_refresh =
                !mainnet_mode && !pinned_from_file && !replicated_p2p;
            let mut current_epoch = bootstrap_info.current_epoch;
            let mut seen_announces: std::collections::HashSet<(u64, usize)> =
                std::collections::HashSet::new();
            let mut epoch_reg: BTreeMap<(u64, usize), ValidatorIdentity> = BTreeMap::new();
            let mut last_hdr_digest = [0u8; 32];
            let mut tip_anchored = false;
            let mut next_height = current_height.saturating_add(1);
            let mut verified_count = 0u64;

            if let Ok(mut bg) = driver_bridge.lock() {
                bg.zoda_cfg = zoda_cfg;
                bg.slot_ms = bootstrap_info.slot_ms;
                bg.genesis_unix_ms = bootstrap_info.genesis_unix_ms;
                bg.nullify_timeout_ms = bootstrap_info.nullify_timeout_ms;
                bg.epoch_upper_depth = bootstrap_info.epoch_upper_depth;
                bg.active_validator_entries = bootstrap_info.validators.clone();
            }

            tracing::info!(
                bootstrap_url = %base,
                chain_id = %driver_chain_id,
                replicated_p2p,
                remote_height = bootstrap_info.current_height,
                validators = active_ids.len(),
                "observer sync started (permissionless QC-verified mode)"
            );

            let poll_ms = (bootstrap_info.slot_ms / 2).clamp(500, 2000);
            let mut poll = tokio::time::interval(Duration::from_millis(poll_ms));
            poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                poll.tick().await;
                let url = format!("{base}/consensus/blocks?from={next_height}&limit=32");
                let resp = match http.get(&url).send().await {
                    Ok(r) if r.status().is_success() => {
                        match read_bounded_response_bytes(r, 8 * 1024 * 1024)
                            .await
                            .and_then(|raw| {
                                serde_json::from_slice::<crate::simplex_join::ConsensusBlocksResponse>(&raw)
                                    .map_err(|e| e.to_string())
                            }) {
                            Ok(b) => b,
                            Err(e) => {
                                tracing::warn!(error = %e, "observer failed to decode /consensus/blocks");
                                continue;
                            }
                        }
                    }
                    Ok(r) => {
                        tracing::warn!(status = %r.status(), "observer /consensus/blocks returned non-2xx");
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "observer failed to poll /consensus/blocks");
                        continue;
                    }
                };
                if resp.chain_id != driver_chain_id {
                    tracing::error!(
                        expected = %driver_chain_id,
                        got = %resp.chain_id,
                        "observer /consensus/blocks chain_id mismatch"
                    );
                    continue;
                }
                // Apply any valid Bonsai-signed epoch announcements using pinned 40-byte pubkeys,
                // enforcing exact replicated.rs validation & bounded memory.
                const MAX_OBSERVER_EPOCH_REG: usize = 2048;
                let max_allowed_epoch = current_epoch.saturating_add(2);
                for ann in &resp.epoch_announces {
                    if epoch_reg.len() >= MAX_OBSERVER_EPOCH_REG {
                        break;
                    }
                    if ann.epoch_index == 0
                        || ann.epoch_index > max_allowed_epoch
                        || ann.validator_id == [0u8; 16]
                        || ann.upper_depth as usize != epoch_upper_depth
                        || ann.base_view != ann.epoch_index.saturating_mul(views_per_epoch)
                    {
                        continue;
                    }
                    if !seen_announces.contains(&(ann.epoch_index, ann.validator_index)) {
                        if let Some(pk) = pinned_bonsai.get(&ann.validator_index) {
                            if verify_epoch_announce(ann, pk) {
                                let vp = active_ids
                                    .iter()
                                    .find(|v| v.index == ann.validator_index)
                                    .map(|v| v.voting_power)
                                    .unwrap_or(1);
                                let id = ValidatorIdentity::from_public_parts(
                                    ann.validator_index,
                                    ann.validator_id,
                                    ann.epoch_root,
                                    ann.base_view,
                                    ann.upper_depth,
                                    vp,
                                );
                                epoch_reg.insert((ann.epoch_index, ann.validator_index), id);
                                seen_announces.insert((ann.epoch_index, ann.validator_index));
                            }
                        }
                    }
                }
                if resp.current_epoch > current_epoch && resp.current_epoch <= max_allowed_epoch {
                    current_epoch = resp.current_epoch;
                }
                let blocks = if resp.blocks.is_empty() && resp.earliest_archived_height > next_height && !tip_anchored {
                    // Upstream pruned older blocks; jump cleanly to earliest archived height.
                    let jump_url = format!(
                        "{base}/consensus/blocks?from={}&limit=32",
                        resp.earliest_archived_height
                    );
                    match http.get(&jump_url).send().await {
                        Ok(r) if r.status().is_success() => {
                            match read_bounded_response_bytes(r, 8 * 1024 * 1024)
                                .await
                                .and_then(|raw| {
                                    serde_json::from_slice::<crate::simplex_join::ConsensusBlocksResponse>(&raw)
                                        .map_err(|e| e.to_string())
                                }) {
                                Ok(b) => b.blocks,
                                Err(_) => continue,
                            }
                        }
                        _ => continue,
                    }
                } else {
                    resp.blocks.clone()
                };

                for (blk_idx, blk) in blocks.iter().cloned().enumerate() {
                    let h = blk.header.height;
                    if !tip_anchored && h > 1 && current_height == 0 {
                        tracing::info!(
                            anchor_height = h,
                            earliest_archived = resp.earliest_archived_height,
                            "observer anchoring at earliest archived upstream block (full history pruned upstream)"
                        );
                        last_hdr_digest = blk.header.parent_hash;
                        tip_anchored = true;
                        next_height = h;
                    }
                    if h != next_height {
                        if h > next_height && resp.earliest_archived_height > next_height {
                            if tip_anchored {
                                tracing::warn!(
                                    expected = next_height,
                                    earliest = resp.earliest_archived_height,
                                    "observer fell behind upstream archive window; re-anchoring"
                                );
                                last_hdr_digest = blk.header.parent_hash;
                                next_height = h;
                            } else {
                                tracing::error!(
                                    expected = next_height,
                                    earliest = resp.earliest_archived_height,
                                    "observer REJECTED archive gap during full-replay sync (fail-closed)"
                                );
                                break;
                            }
                        } else {
                            continue;
                        }
                    }
                    if h > 1 && tip_anchored && blk.header.parent_hash != last_hdr_digest {
                        tracing::warn!(
                            height = h,
                            "observer rejected block: parent_hash chain linkage mismatch"
                        );
                        break;
                    }

                    // Decode txs & votes.
                    let dec = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).ok();
                    let mut v1_txs: Vec<Vec<u8>> = Vec::with_capacity(blk.v1_txs_b64.len());
                    let mut decode_ok = true;
                    for s in &blk.v1_txs_b64 {
                        match dec(s) {
                            Some(b) => v1_txs.push(b),
                            None => {
                                decode_ok = false;
                                break;
                            }
                        }
                    }
                    let mut pq_txs: Vec<Vec<u8>> = Vec::with_capacity(blk.pq_txs_b64.len());
                    if decode_ok {
                        for s in &blk.pq_txs_b64 {
                            match dec(s) {
                                Some(b) => pq_txs.push(b),
                                None => {
                                    decode_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    let mut not_votes: Vec<(usize, Vec<u8>)> =
                        Vec::with_capacity(blk.notarize_votes_b64.len());
                    if decode_ok {
                        for (idx, s) in &blk.notarize_votes_b64 {
                            match dec(s) {
                                Some(b) => not_votes.push((*idx, b)),
                                None => {
                                    decode_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    let mut fin_votes: Vec<(usize, Vec<u8>)> =
                        Vec::with_capacity(blk.finalize_votes_b64.len());
                    if decode_ok {
                        for (idx, s) in &blk.finalize_votes_b64 {
                            match dec(s) {
                                Some(b) => fin_votes.push((*idx, b)),
                                None => {
                                    decode_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if !decode_ok {
                        tracing::warn!(height = h, "observer rejected block: invalid base64 payload");
                        break;
                    }

                    let da_payload = if blk.da_mode == "replicated" {
                        penumbra_consensus_simplex::encode_replicated_da_payload(
                            blk.slot_time_ms,
                            &v1_txs,
                            &pq_txs,
                        )
                        .unwrap_or_default()
                    } else {
                        let mut combined: Vec<Vec<u8>> = Vec::with_capacity(v1_txs.len() + pq_txs.len());
                        combined.extend(v1_txs.iter().cloned());
                        combined.extend(pq_txs.iter().cloned());
                        postcard::to_allocvec(&combined).unwrap_or_default()
                    };

                    // Pick validator identities covering `blk.header.view`.
                    let mut verify_ids: Vec<ValidatorIdentity> = active_ids
                        .iter()
                        .map(|base_id| {
                            epoch_reg
                                .iter()
                                .find(|((_, idx), reg_id)| {
                                    *idx == base_id.index && reg_id.registration.contains(blk.header.view)
                                })
                                .map(|(_, reg_id)| reg_id.clone())
                                .unwrap_or_else(|| base_id.clone())
                        })
                        .collect();

                    let mut qc_res = verify_observer_block_qc(
                        &blk.header,
                        &da_payload,
                        zoda_cfg,
                        &not_votes,
                        &fin_votes,
                        &verify_ids,
                    );
                    // Unauthenticated epoch identity refresh is allowed ONLY off mainnet when
                    // no pinned validators-public.json was provided and upstream is non-replicated devnet.
                    if qc_res.is_err() && allow_unauth_devnet_refresh {
                        let refreshed: Vec<ValidatorIdentity> = resp
                            .validators
                            .iter()
                            .filter_map(|e| e.to_identity().ok())
                            .collect();
                        if !refreshed.is_empty()
                            && refreshed.iter().any(|v| v.registration.contains(blk.header.view))
                        {
                            qc_res = verify_observer_block_qc(
                                &blk.header,
                                &da_payload,
                                zoda_cfg,
                                &not_votes,
                                &fin_votes,
                                &refreshed,
                            );
                            if qc_res.is_ok() {
                                active_ids = refreshed.clone();
                                verify_ids = refreshed;
                                if let Ok(mut bg) = driver_bridge.lock() {
                                    bg.active_validator_entries = resp.validators.clone();
                                }
                            }
                        }
                    }

                    let digest = match qc_res {
                        Ok(d) => d,
                        Err(err) => {
                            tracing::warn!(
                                height = h,
                                view = blk.header.view,
                                error = %err,
                                "observer REJECTED block (QC/ZODA verification failed)"
                            );
                            break;
                        }
                    };
                    let _ = verify_ids;

                    // Observer mode follows QC-verified headers & hashes without running an
                    // incomplete local JMT replay that lacks `commit_pq_pool_state_root`.
                    let Ok(post_app_hash) = hex::decode(blk.post_app_hash_hex.trim())
                        .ok()
                        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                        .ok_or(())
                    else {
                        tracing::error!(
                            height = h,
                            "observer REJECTED block (missing or invalid 32-byte post_app_hash_hex)"
                        );
                        break;
                    };
                    // Verify validator-committed QMDB rollup execution proof BEFORE advancing
                    // observer state or accepting block H so deferring/rejecting never skips H.
                    let has_rollup_tx = pq_txs.iter().any(|raw_pq| {
                        matches!(
                            penumbra_consensus_simplex::syndicate_rollup::decode_rollup_consensus_tx(raw_pq),
                            Some(Ok(_))
                        )
                    });
                    let exec_key = format!("consensus/rollup_exec/{h:012}").into_bytes();
                    let verified_exec_set: Option<std::collections::BTreeSet<[u8; 32]>> = if let (
                        Some(ref hashes),
                        Some(ref proof),
                    ) = (
                        &blk.executed_rollup_tx_hashes,
                        &blk.executed_rollup_tx_proof,
                    ) {
                        let auth_qmdb_root_opt: Option<[u8; 32]> = if blk.da_mode == "single_host" {
                            Some(blk.header.app_state_root)
                        } else if let Some(next_blk) = blocks.get(blk_idx + 1) {
                            if next_blk.header.height == h.saturating_add(1)
                                && next_blk.header.parent_hash == digest
                            {
                                let ndec = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).ok();
                                let nv1: Option<Vec<Vec<u8>>> = next_blk.v1_txs_b64.iter().map(|s| ndec(s)).collect();
                                let npq: Option<Vec<Vec<u8>>> = next_blk.pq_txs_b64.iter().map(|s| ndec(s)).collect();
                                let nnot: Option<Vec<(usize, Vec<u8>)>> = next_blk.notarize_votes_b64.iter().map(|(i, s)| ndec(s).map(|b| (*i, b))).collect();
                                let nfin: Option<Vec<(usize, Vec<u8>)>> = next_blk.finalize_votes_b64.iter().map(|(i, s)| ndec(s).map(|b| (*i, b))).collect();
                                match (nv1, npq, nnot, nfin) {
                                    (Some(v1), Some(pq), Some(notv), Some(finv)) => {
                                        let nda = if next_blk.da_mode == "replicated" {
                                            penumbra_consensus_simplex::encode_replicated_da_payload(next_blk.slot_time_ms, &v1, &pq).unwrap_or_default()
                                        } else {
                                            let mut c = Vec::with_capacity(v1.len() + pq.len());
                                            c.extend(v1);
                                            c.extend(pq);
                                            postcard::to_allocvec(&c).unwrap_or_default()
                                        };
                                        let nids: Vec<ValidatorIdentity> = active_ids
                                            .iter()
                                            .map(|base_id| {
                                                epoch_reg
                                                    .iter()
                                                    .find(|((_, idx), reg_id)| {
                                                        *idx == base_id.index && reg_id.registration.contains(next_blk.header.view)
                                                    })
                                                    .map(|(_, reg_id)| reg_id.clone())
                                                    .unwrap_or_else(|| base_id.clone())
                                            })
                                            .collect();
                                        if verify_observer_block_qc(&next_blk.header, &nda, zoda_cfg, &notv, &finv, &nids).is_ok() {
                                            Some(next_blk.header.app_state_root)
                                        } else {
                                            None
                                        }
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        match auth_qmdb_root_opt {
                            Some(auth_root) => {
                                let ok = postcard::to_allocvec(hashes).ok().is_some_and(|val| {
                                    penumbra_consensus_simplex::verify_qmdb_inclusion(
                                        &auth_root,
                                        &exec_key,
                                        &val,
                                        proof,
                                    )
                                });
                                if !ok {
                                    tracing::error!(height = h, "observer REJECTED block (invalid rollup_exec QMDB proof)");
                                    break;
                                }
                                Some(hashes.iter().copied().collect())
                            }
                            None if has_rollup_tx => {
                                // Defer block H until H+1 arrives so H's QMDB root is QC-authenticated.
                                break;
                            }
                            None => None,
                        }
                    } else if has_rollup_tx {
                        tracing::error!(height = h, "observer REJECTED block (missing rollup_exec proof for rollup tx)");
                        break;
                    } else {
                        None
                    };

                    tip_anchored = true;
                    current_height = h;
                    last_app_hash = post_app_hash;

                    last_hdr_digest = digest;
                    verified_count = verified_count.saturating_add(1);
                    next_height = h.saturating_add(1);

                    let mut combined: Vec<Vec<u8>> = Vec::with_capacity(v1_txs.len() + pq_txs.len());
                    combined.extend(v1_txs);
                    combined.extend(pq_txs.iter().cloned());
                    if let Ok(mut pg) = driver_proxy.write() {
                        pg.latest_height = h;
                        pg.blocks.insert(
                            h,
                            BlockRecord {
                                height: h,
                                block_hash: digest,
                                app_hash: post_app_hash,
                                timestamp_ms: blk.slot_time_ms,
                                txs: combined,
                            },
                        );
                        if pg.blocks.len() > 4096 {
                            let cutoff = h.saturating_sub(4096);
                            pg.blocks.retain(|&bh, _| bh > cutoff);
                        }
                    }

                    // Replay P2RL rollup transactions in observer mode with cryptographic verification,
                    // offloading expensive ZK proof verification to spawn_blocking outside the mutex.
                    let mut obs_zk_count = 0usize;
                    for raw_pq in &pq_txs {
                        if let Some(ref exec_set) = verified_exec_set {
                            let txk = penumbra_consensus_simplex::tx_dedup_key(2, raw_pq);
                            if !exec_set.contains(&txk) {
                                continue;
                            }
                        }
                        let Some(Ok(rtx)) =
                            penumbra_consensus_simplex::syndicate_rollup::decode_rollup_consensus_tx(raw_pq)
                        else {
                            continue;
                        };
                        use penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx;
                        match rtx {
                            RollupConsensusTx::SubmitBlock { mut input, zk_proof_bytes } => {
                                if obs_zk_count >= MAX_ROLLUP_ZK_PROOFS_PER_BLOCK {
                                    continue;
                                }
                                let Some(raw_p) = zk_proof_bytes else { continue };
                                let rid = input.rollup_id.trim().to_string();
                                let rh = input.rollup_height;
                                let snap = driver_bridge.lock().ok().and_then(|bg| {
                                    let rec = bg.syndicate_rollups.rollups.get(&rid)?;
                                    let remaining_cap = rec.treasury_escrow_cap_micro.saturating_sub(rec.treasury_disbursed_micro);
                                    let prev_seq = rec.consumed_inbox_seq;
                                    let entries: Vec<_> = if input.consumed_inbox_seq > prev_seq {
                                        let slice: Vec<_> = rec
                                            .inbox
                                            .iter()
                                            .filter(|e| e.seq > prev_seq && e.seq <= input.consumed_inbox_seq)
                                            .cloned()
                                            .collect();
                                        if slice.len() as u64 != (input.consumed_inbox_seq - prev_seq) {
                                            return None;
                                        }
                                        slice
                                    } else {
                                        Vec::new()
                                    };
                                    Some((
                                        bg.chain_id.clone(),
                                        rec.program_id_hex.clone(),
                                        rec.state_root_hex.clone(),
                                        remaining_cap,
                                        prev_seq,
                                        entries,
                                    ))
                                });
                                let Some((cid, exp_prog, exp_prev, rem_cap, prev_seq, entries)) = snap else {
                                    continue;
                                };
                                obs_zk_count += 1;
                                let new_root = input.new_state_root_hex.clone();
                                let da_hash = input.da_blob_hash_hex.clone();
                                let deltas = input.settlement_deltas.clone();
                                let next_prog = input.next_program_id_hex.clone();
                                let next_cols = input.next_collators.clone();
                                let new_seq = input.consumed_inbox_seq;
                                let rid_c = rid.clone();
                                let cid_c = cid.clone();
                                let verify_res = tokio::task::spawn_blocking(move || {
                                    let ctx = penumbra_consensus_simplex::syndicate_rollup_zk::RollupZkVerifyContext {
                                        chain_id: &cid_c,
                                        rollup_id: &rid_c,
                                        expected_program_id_hex: &exp_prog,
                                        expected_prev_state_root_hex: &exp_prev,
                                        new_state_root_hex: &new_root,
                                        da_blob_hash_hex: &da_hash,
                                        rollup_height: rh,
                                        remaining_cap_micro: rem_cap,
                                        settlement_deltas: &deltas,
                                        next_program_id_hex: next_prog.as_deref(),
                                        next_collators: next_cols.as_deref(),
                                        prev_consumed_inbox_seq: prev_seq,
                                        new_consumed_inbox_seq: new_seq,
                                        consumed_inbox_entries: &entries,
                                    };
                                    penumbra_consensus_simplex::syndicate_rollup_zk::verify_rollup_zk_proof(
                                        &ctx,
                                        &raw_p,
                                        penumbra_consensus_simplex::syndicate_rollup_zk::AdmissionPolicy::Release128,
                                    )
                                })
                                .await;
                                let Ok(Ok(verified)) = verify_res else { continue };
                                input.zk_proof_verified = true;
                                input.zk_proof_mode = Some(verified.mode);
                                input.zk_proof_bytes = Some(verified.proof_bytes);
                                if let Ok(mut bg) = driver_bridge.lock() {
                                    if bg.syndicate_rollups.submit_block_with_context(&cid, h, input).is_ok() {
                                        bg.syndicate_rollups.record_da_batch(&rid, rh, verified.batch_words, None);
                                        bg.syndicate_rollups.record_verified_state_words(&rid, verified.new_state_words);
                                    }
                                }
                            }
                            other => {
                                if let Ok(mut bg) = driver_bridge.lock() {
                                    match other {
                                        RollupConsensusTx::RegisterRollup(mut input) => {
                                            if penumbra_pq_pool::PqAddress::from_penumbra2_string(
                                                input.treasury_pq_addr.trim(),
                                            )
                                            .is_none()
                                            {
                                                continue;
                                            }
                                            input.l1_height = h;
                                            let (pd, pa) = resolve_syndicate_bond_asset(&bg.launchpad, &input.share_token_id);
                                            if let Ok(rec) = bg.syndicate_rollups.register_rollup(input) {
                                                if let Some(r) = bg.syndicate_rollups.rollups.get_mut(&rec.rollup_id) {
                                                    r.bond_denom = Some(pd);
                                                    r.bond_asset_id_hex = Some(hex::encode(pa));
                                                }
                                            }
                                        }
                                        RollupConsensusTx::DepositInbox {
                                            rollup_id,
                                            sender_pq_addr,
                                            denom,
                                            amount_micro,
                                            memo,
                                            deposit_pq_tx_bytes,
                                            deposit_note_bytes,
                                            deposit_output_index,
                                            user_nonce_hex,
                                            sender_ek_hex,
                                        } => {
                                            let denom_clean = denom.trim();
                                            if denom_clean.is_empty()
                                                || denom_clean.len() > penumbra_consensus_simplex::syndicate_rollup::MAX_STR_FIELD_BYTES
                                                || denom_clean.as_bytes().contains(&0)
                                                || memo.len() > penumbra_consensus_simplex::syndicate_rollup::MAX_MEMO_BYTES
                                                || memo.as_bytes().contains(&0)
                                                || amount_micro == 0
                                                || penumbra_pq_pool::PqAddress::from_penumbra2_string(sender_pq_addr.trim()).is_none()
                                            {
                                                continue;
                                            }
                                            let Some(nonce_hex) = user_nonce_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                                                continue;
                                            };
                                            let Ok(nonce) = decode_hex_32(nonce_hex) else { continue };
                                            let Ok(dep_tx) = postcard::from_bytes::<PqTransaction>(&deposit_pq_tx_bytes) else { continue };
                                            if !dep_tx.body.external_flows.is_empty() || !dep_tx.body.swaps.is_empty() {
                                                continue;
                                            }
                                            let Ok(dep_note) = postcard::from_bytes::<PqNote>(&deposit_note_bytes) else { continue };
                                            let rid = rollup_id.trim();
                                            let Ok(sender_ek_clean) = penumbra_consensus_simplex::syndicate_rollup::validate_optional_mlkem_ek_hex(sender_ek_hex) else {
                                                continue;
                                            };
                                            let exp_rseed = penumbra_consensus_simplex::syndicate_rollup::derive_rollup_deposit_rseed(
                                                &bg.chain_id,
                                                rid,
                                                sender_pq_addr.trim(),
                                                &memo,
                                                &nonce,
                                                sender_ek_clean.as_deref(),
                                            );
                                            let vault_addr = penumbra_consensus_simplex::syndicate_rollup::rollup_vault_address(&bg.chain_id, rid);
                                            if dep_note.rseed != exp_rseed
                                                || dep_note.address != vault_addr
                                                || dep_note.amount != amount_micro
                                                || dep_note.asset_id != asset_id_from_denom(denom_clean)
                                                || dep_tx.body.output_commitments.get(deposit_output_index) != Some(&dep_note.commitment())
                                            {
                                                continue;
                                            }
                                            let tx_hash = hex::encode(dep_tx.body.effect_hash());
                                            let _ = bg.syndicate_rollups.deposit_inbox_with_ek(
                                                rid,
                                                sender_pq_addr,
                                                denom_clean.to_string(),
                                                amount_micro,
                                                memo,
                                                tx_hash,
                                                h,
                                                sender_ek_clean,
                                            );
                                        }
                                        RollupConsensusTx::ForceExit { rollup_id, inbox_seq } => {
                                            let _ = bg.syndicate_rollups.commit_force_exit(&rollup_id, inbox_seq, h);
                                        }
                                        RollupConsensusTx::AddCollator { rollup_id, mut collator, bond_pq_tx_bytes, bond_note_bytes, bond_output_index } => {
                                            collator.clear_private_bond_fields();
                                            let rid = rollup_id.trim().to_string();
                                            let Some((bond_denom, bond_asset_id, min_bond, needs_pin)) = bg
                                                .syndicate_rollups
                                                .rollups
                                                .get(&rid)
                                                .map(|r| {
                                                    let (bd, aid) = resolve_rollup_bond_asset(&bg.launchpad, r);
                                                    (bd, aid, r.min_collator_bond_micro, r.bond_denom.is_none())
                                                })
                                            else {
                                                continue;
                                            };
                                            if collator.bond_micro < min_bond {
                                                continue;
                                            }
                                            let had_bond_tx = min_bond > 0 || bond_pq_tx_bytes.is_some();
                                            if had_bond_tx {
                                                let (Some(txb), Some(nb)) = (bond_pq_tx_bytes, bond_note_bytes) else {
                                                    continue;
                                                };
                                                let bond_addr = penumbra_consensus_simplex::syndicate_rollup::rollup_bond_vault_address(&bg.chain_id, &rid);
                                                let (Ok(btx), Ok(bnote)) = (
                                                    postcard::from_bytes::<PqTransaction>(&txb),
                                                    postcard::from_bytes::<PqNote>(&nb),
                                                ) else {
                                                    continue;
                                                };
                                                if !btx.body.external_flows.is_empty()
                                                    || !btx.body.swaps.is_empty()
                                                    || bnote.address != bond_addr
                                                    || bnote.asset_id != bond_asset_id
                                                    || bnote.amount != collator.bond_micro
                                                    || btx.body.output_commitments.get(bond_output_index) != Some(&bnote.commitment())
                                                {
                                                    continue;
                                                }
                                                collator.bond_locked_on_l1 = true;
                                                collator.bond_tx_hash = Some(hex::encode(btx.body.effect_hash()));
                                            }
                                            if bg.syndicate_rollups.add_collator(&rid, collator).is_ok()
                                                && needs_pin
                                                && had_bond_tx
                                            {
                                                if let Some(r) = bg.syndicate_rollups.rollups.get_mut(&rid) {
                                                    r.bond_denom = Some(bond_denom);
                                                    r.bond_asset_id_hex = Some(hex::encode(bond_asset_id));
                                                }
                                            }
                                        }
                                        RollupConsensusTx::RequestUnbond { rollup_id, collator_id, sig } => {
                                            let cid = bg.chain_id.clone();
                                            let _ = bg.syndicate_rollups.request_unbond(&cid, &rollup_id, &collator_id, &sig, h);
                                        }
                                        RollupConsensusTx::ClaimUnbond { rollup_id, collator_id } => {
                                            let _ = bg.syndicate_rollups.claim_unbond(&rollup_id, &collator_id, h);
                                        }
                                        RollupConsensusTx::SubmitEquivocation {
                                            rollup_id,
                                            rollup_height,
                                            collator_id,
                                            header_a,
                                            sig_a,
                                            header_b,
                                            sig_b,
                                        } => {
                                            let cid = bg.chain_id.clone();
                                            let _ = bg.syndicate_rollups.submit_equivocation(
                                                &cid,
                                                &rollup_id,
                                                rollup_height,
                                                &collator_id,
                                                &header_a,
                                                &sig_a,
                                                &header_b,
                                                &sig_b,
                                                h,
                                            );
                                        }
                                        RollupConsensusTx::SubmitBlock { .. } => {}
                                    }
                                }
                            }
                        }
                    }
                    if let Ok(mut bg) = driver_bridge.lock() {
                        bg.height = h;
                        bg.view = blk.header.view;
                        bg.last_header_digest = digest;
                        bg.last_app_hash = post_app_hash;
                        bg.last_block_time_ms = blk.slot_time_ms;
                        bg.last_block_tx_count = blk.header.tx_count as usize;
                        bg.last_zoda_root = blk.header.zoda_root;
                        bg.verified_blocks = verified_count;
                        record_archived_block_dto(&mut bg.archived_blocks, blk);
                    }
                    if verified_count <= 3 || verified_count % 10 == 0 {
                        tracing::info!(
                            height = h,
                            verified_blocks = verified_count,
                            app_hash = %hex::encode(post_app_hash),
                            "observer verified and followed Simplex block"
                        );
                    }
                }
            }
        }
        let kms_http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(600))
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let mut view: u64 = initial_view;
        let mut last_header_digest = [0u8; 32];
        let mut last_slot_time_ms: u64 = 0;
        let eff_empty_block_interval_ms = if replicated_driver.is_some() {
            0
        } else {
            empty_block_interval_ms
        };
        let mut pacer = BlockPacer::new(slot_ms, eff_empty_block_interval_ms);
        let mut evm_dex_seeded = false;
        let mut pq_overflow: VecDeque<PendingPqTx> = VecDeque::new();
        let mut p2p_v1_waiters: HashMap<Hash32, Vec<oneshot::Sender<Result<(), String>>>> =
            HashMap::new();
        let mut p2p_pq_waiters: HashMap<
            Hash32,
            Vec<(
                Vec<String>,
                Option<penumbra_pq_pool::PqAddress>,
                oneshot::Sender<PqSubmitTxResponse>,
            )>,
        > = HashMap::new();
        let mut pending_replicated_rot_proof: Option<(
            u64,
            Vec<u8>,
            Vec<u8>,
            penumbra_consensus_simplex::QmdbInclusionProof,
        )> = None;

        loop {
            let (
                next_height,
                block_view,
                slot_time_ms,
                header_app_hash,
                v1_batch,
                pq_batch,
                faucet_batch,
                ibc_relay_batch,
                dex_mm_close_batch,
                p2p_finalized,
            ): (
                u64,
                u64,
                u64,
                Hash32,
                Vec<(Vec<u8>, Option<oneshot::Sender<Result<(), String>>>)>,
                Vec<(
                    Vec<u8>,
                    Vec<String>,
                    Option<penumbra_pq_pool::PqAddress>,
                    Option<oneshot::Sender<PqSubmitTxResponse>>,
                )>,
                Vec<PendingFaucetMint>,
                Vec<PendingIbcRelay>,
                Vec<PendingDexMmClose>,
                Option<(
                    Hash32,
                    Hash32,
                    usize,
                    usize,
                    u64,
                    Vec<ConsensusFaultEvidence>,
                    SimplexBlockHeader,
                    Vec<(usize, Vec<u8>)>,
                    Vec<(usize, Vec<u8>)>,
                    Vec<ValidatorIdentity>,
                    Option<(u64, Vec<ValidatorIdentity>)>,
                    oneshot::Sender<Hash32>,
                )>,
            ) = if let Some((ref p2p_handle, ref mut p2p_block_rx)) = replicated_driver {
                let blk = loop {
                    tokio::select! {
                        Some((tx_bytes, reply)) = v1_tx_rx.recv() => {
                            let k = blake3_hash(b"penumbra2-p2p-v1-waiter", &tx_bytes);
                            if let Some(r) = reply {
                                if p2p_v1_waiters.len() >= 4096 {
                                    p2p_v1_waiters.retain(|_, v| {
                                        v.retain(|s| !s.is_closed());
                                        !v.is_empty()
                                    });
                                }
                                if p2p_v1_waiters.len() < 8192 {
                                    p2p_v1_waiters.entry(k).or_default().push(r);
                                } else {
                                    let _ = r.send(Err("server busy: too many pending waiters".to_string()));
                                }
                            }
                            p2p_handle.gossip_v1_tx(tx_bytes);
                        }
                        Some(item) = pq_tx_rx.recv() => {
                            let k = blake3_hash(b"penumbra2-p2p-pq-waiter", &item.tx_bytes);
                            if p2p_pq_waiters.len() >= 4096 {
                                p2p_pq_waiters.retain(|_, v| {
                                    v.retain(|(_, _, s)| !s.is_closed());
                                    !v.is_empty()
                                });
                            }
                            if p2p_pq_waiters.len() < 8192 {
                                p2p_pq_waiters
                                    .entry(k)
                                    .or_default()
                                    .push((item.encrypted_memos, item.swap_recipient, item.reply));
                            } else {
                                let _ = item.reply.send(PqSubmitTxResponse {
                                    ok: false,
                                    height: 0,
                                    view: 0,
                                    epoch: 0,
                                    first_output_pos: 0,
                                    output_count: 0,
                                    block_ms: 0.0,
                                    zoda_root: String::new(),
                                    notarize_bytes: 0,
                                    finalize_bytes: 0,
                                    error: Some("server busy: too many pending waiters".to_string()),
                                    swap_output_notes: Vec::new(),
                                });
                            }
                            p2p_handle.gossip_pq_tx(item.tx_bytes);
                        }
                        Some(item) = faucet_rx.recv() => {
                            let _ = item.reply.send(Err(
                                "local faucet mint disabled in replicated multi-process P2P consensus mode".to_string()
                            ));
                        }
                        Some(item) = ibc_relay_rx.recv() => {
                            let _ = item.reply.send(Err(
                                "local-only ibc relay disabled in replicated multi-process P2P consensus mode".to_string()
                            ));
                        }
                        Some(item) = dex_mm_close_rx.recv() => {
                            let _ = item.reply.send(Err(
                                "local-only dex mm close disabled in replicated multi-process P2P consensus mode".to_string()
                            ));
                        }
                        maybe_blk = p2p_block_rx.recv() => {
                            match maybe_blk {
                                Some(b) => break b,
                                None => return,
                            }
                        }
                    }
                };
                p2p_v1_waiters.retain(|_, v| {
                    v.retain(|s| !s.is_closed());
                    !v.is_empty()
                });
                p2p_pq_waiters.retain(|_, v| {
                    v.retain(|(_, _, s)| !s.is_closed());
                    !v.is_empty()
                });
                let mut v1_items = Vec::with_capacity(blk.v1_txs.len());
                for tx_bytes in blk.v1_txs {
                    let k = blake3_hash(b"penumbra2-p2p-v1-waiter", &tx_bytes);
                    let reply = p2p_v1_waiters
                        .get_mut(&k)
                        .and_then(|v| if v.is_empty() { None } else { Some(v.remove(0)) });
                    if p2p_v1_waiters.get(&k).map(|v| v.is_empty()).unwrap_or(false) {
                        p2p_v1_waiters.remove(&k);
                    }
                    v1_items.push((tx_bytes, reply));
                }
                let mut pq_items = Vec::with_capacity(blk.pq_txs.len());
                for tx_bytes in blk.pq_txs {
                    let k = blake3_hash(b"penumbra2-p2p-pq-waiter", &tx_bytes);
                    let (memos, swap_recip, reply) = match p2p_pq_waiters
                        .get_mut(&k)
                        .and_then(|v| if v.is_empty() { None } else { Some(v.remove(0)) })
                    {
                        Some((m, sr, r)) => (m, sr, Some(r)),
                        None => (Vec::new(), None, None),
                    };
                    if p2p_pq_waiters.get(&k).map(|v| v.is_empty()).unwrap_or(false) {
                        p2p_pq_waiters.remove(&k);
                    }
                    pq_items.push((tx_bytes, memos, swap_recip, reply));
                }
                last_slot_time_ms = blk.slot_time_ms;
                (
                    blk.height,
                    blk.view,
                    blk.slot_time_ms,
                    blk.prev_app_hash,
                    v1_items,
                    pq_items,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Some((
                        blk.header_digest,
                        blk.zoda_root,
                        blk.notarize_bytes,
                        blk.finalize_bytes,
                        blk.nullified_slots,
                        blk.faults,
                        blk.header,
                        blk.notarize_votes,
                        blk.finalize_votes,
                        blk.active_identities,
                        blk.next_epoch_identities,
                        blk.commit_ack,
                    )),
                )
            } else {
                let mut first_v1 = None;
                let mut first_faucet = None;
                let mut first_ibc = None;
                let mut first_dex_mm_close = None;
                match pacer.next_wait_mode(Instant::now(), !pq_overflow.is_empty()) {
                    BlockWaitMode::Active(wait) => {
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                    }
                    BlockWaitMode::Idle {
                        min_slot_wait,
                        heartbeat_wait,
                    } => {
                        let wake_at = Instant::now();
                        let mut woke_by_tx = false;
                        tokio::select! {
                            res = v1_tx_rx.recv() => match res {
                                Some(item) => { first_v1 = Some(item); woke_by_tx = true; }
                                None => return,
                            },
                            res = pq_tx_rx.recv() => match res {
                                Some(item) => { pq_overflow.push_back(item); woke_by_tx = true; }
                                None => return,
                            },
                            res = faucet_rx.recv() => match res {
                                Some(item) => { first_faucet = Some(item); woke_by_tx = true; }
                                None => return,
                            },
                            res = ibc_relay_rx.recv() => match res {
                                Some(item) => { first_ibc = Some(item); woke_by_tx = true; }
                                None => return,
                            },
                            res = dex_mm_close_rx.recv() => match res {
                                Some(item) => { first_dex_mm_close = Some(item); woke_by_tx = true; }
                                None => return,
                            },
                            () = tokio::time::sleep(heartbeat_wait) => {}
                        }
                        if woke_by_tx {
                            let rem = min_slot_wait.saturating_sub(wake_at.elapsed());
                            if !rem.is_zero() {
                                tokio::time::sleep(rem).await;
                            }
                        }
                    }
                }
                let next_height = current_height + 1;
                // Enforce strictly monotonic block timestamps for 07-tendermint light client safety
                let slot_time_ms = now_unix_ms().max(last_slot_time_ms.saturating_add(1));
                last_slot_time_ms = slot_time_ms;
                // Capture pre-commit JMT root (JMT(H-1)): CometBFT ABCI embeds JMT(H-1) in Header(H).app_hash
                // so Header(H+1).app_hash == JMT(H), matching Penumbra IBC proof_height = H + 1!
                let header_app_hash = last_app_hash;

                // Drain all queued v1 gRPC txs & penumbra-2 PQ txs into this slot batch!
                let mut v1_batch = Vec::new();
                if let Some(item) = first_v1 {
                    v1_batch.push(item);
                }
                while let Ok(item) = v1_tx_rx.try_recv() {
                    v1_batch.push(item);
                }
                let max_pq_txs = effective_max_block_pq_txs();
                let max_pq_bytes = effective_max_block_pq_bytes();
                let mut pq_batch = Vec::new();
                let mut pq_batch_bytes = 0usize;
                while pq_batch.len() < max_pq_txs {
                    let next_item = match pq_overflow.pop_front() {
                        Some(item) => item,
                        None => match pq_tx_rx.try_recv() {
                            Ok(item) => item,
                            Err(_) => break,
                        },
                    };
                    if !pq_batch.is_empty()
                        && pq_batch_bytes.saturating_add(next_item.tx_bytes.len()) > max_pq_bytes
                    {
                        pq_overflow.push_front(next_item);
                        break;
                    }
                    pq_batch_bytes = pq_batch_bytes.saturating_add(next_item.tx_bytes.len());
                    pq_batch.push((
                        next_item.tx_bytes,
                        next_item.encrypted_memos,
                        next_item.swap_recipient,
                        Some(next_item.reply),
                    ));
                }
                let mut faucet_batch = Vec::new();
                if let Some(item) = first_faucet {
                    faucet_batch.push(item);
                }
                while let Ok(item) = faucet_rx.try_recv() {
                    faucet_batch.push(item);
                }
                let mut ibc_relay_batch = Vec::new();
                if let Some(item) = first_ibc {
                    ibc_relay_batch.push(item);
                }
                while let Ok(item) = ibc_relay_rx.try_recv() {
                    ibc_relay_batch.push(item);
                }
                let mut dex_mm_close_batch = Vec::new();
                if let Some(item) = first_dex_mm_close {
                    dex_mm_close_batch.push(item);
                }
                while let Ok(item) = dex_mm_close_rx.try_recv() {
                    dex_mm_close_batch.push(item);
                }
                let had_activity = !v1_batch.is_empty()
                    || !pq_batch.is_empty()
                    || !faucet_batch.is_empty()
                    || !ibc_relay_batch.is_empty()
                    || !dex_mm_close_batch.is_empty();
                pacer.record_block(Instant::now(), had_activity);
                (
                    next_height,
                    view,
                    slot_time_ms,
                    header_app_hash,
                    v1_batch,
                    pq_batch,
                    faucet_batch,
                    ibc_relay_batch,
                    dex_mm_close_batch,
                    None,
                )
            };
            view = block_view;
            let t0 = Instant::now();

            let begin_req = match make_begin_block(&driver_chain_id, next_height, slot_time_ms, header_app_hash, &v1_commit_votes) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(?e, "failed to construct BeginBlock");
                    continue;
                }
            };
            let mut block_ibc_events: Vec<tendermint::abci::Event> = Vec::new();
            let begin_events = app.begin_block(&begin_req).await;
            block_ibc_events.extend(begin_events);

            // Seed INJ/PAS/ETH/BNB orderbooks idempotently on first block when --seed-dex is set.
            if seed_dex && !evm_dex_seeded && replicated_driver.is_none() {
                evm_dex_seeded = true;
                let snap = driver_storage.latest_snapshot();
                if let Err(e) = ensure_evm_bridge_dex_liquidity(&mut app, Some(&snap), &driver_chain_id, false).await {
                    tracing::warn!(?e, "failed to seed EVM bridge DEX liquidity");
                }
            }

            // 0. Mint real old-pool (penumbra-1) testnet faucet shielded notes into this block!
            let mut faucet_results: Vec<(
                oneshot::Sender<Result<FaucetResponse, String>>,
                Result<FaucetResponse, String>,
            )> = Vec::with_capacity(faucet_batch.len());
            for item in faucet_batch {
                let mut minted = Vec::with_capacity(item.notes.len());
                let mut mint_err: Option<String> = None;
                for (symbol, meta, amt, display_amount) in &item.notes {
                    app.register_asset_denom(meta).await;
                    let val = SdkValue {
                        amount: Amount::from(*amt as u128),
                        asset_id: meta.id(),
                    };
                    match app.mint_testnet_note(val, &item.address).await {
                        Ok(()) => {
                            minted.push(FaucetMintedItem {
                                symbol: symbol.clone(),
                                denom: meta.base_denom().denom.clone(),
                                amount_base: *amt,
                                display_amount: display_amount.clone(),
                            });
                        }
                        Err(e) => {
                            mint_err = Some(format!("mint {symbol}: {e}"));
                            break;
                        }
                    }
                }
                match mint_err {
                    None => {
                        if let Ok(mut bg) = driver_bridge.lock() {
                            let short_addr: String = item.address_str.chars().take(18).collect();
                            let summary_items: Vec<String> =
                                minted.iter().map(|m| m.display_amount.clone()).collect();
                            push_tape(
                                &mut bg,
                                "faucet",
                                "UM",
                                "penumbra-1",
                                format!("Minted {} -> {}...", summary_items.join(" + "), short_addr),
                                None,
                            );
                        }
                        faucet_results.push((
                            item.reply,
                            Ok(FaucetResponse {
                                ok: true,
                                address: item.address_str,
                                height: next_height,
                                minted,
                            }),
                        ));
                    }
                    Some(e) => {
                        faucet_results.push((item.reply, Err(e)));
                    }
                }
            }

            // 0b. Process devnet MM DEX position close-and-refund requests inside this block.
            let mut dex_mm_close_results: Vec<(
                oneshot::Sender<Result<DexMmCloseResponse, String>>,
                Result<DexMmCloseResponse, String>,
            )> = Vec::with_capacity(dex_mm_close_batch.len());
            for item in dex_mm_close_batch {
                let mut sdk_ids = Vec::with_capacity(item.nonces.len());
                if let Ok(mut g) = driver_bridge.lock() {
                    for nonce in &item.nonces {
                        let pq_pid = penumbra_pq_pool::position_id_from_nonce(nonce);
                        let found = g.pq_dex_positions.remove(nonce);
                        let found2 = g.pq_dex_positions.remove(&pq_pid);
                        if let Some(sdk_id) = found.or(found2) {
                            sdk_ids.push(sdk_id);
                        }
                    }
                    if !sdk_ids.is_empty() {
                        persist_pq_dex_positions(&g);
                    }
                }
                let mut closed = 0usize;
                let mut totals: BTreeMap<[u8; 32], (penumbra_sdk_asset::asset::Id, u128)> = BTreeMap::new();
                let mut close_err: Option<String> = None;
                for sdk_id in sdk_ids {
                    match app
                        .close_dex_position(&penumbra_sdk_dex::lp::position::Id(sdk_id))
                        .await
                    {
                        Ok(Some((a1, r1, a2, r2))) => {
                            closed += 1;
                            if r1 > 0 {
                                let e = totals.entry(a1.0.to_bytes()).or_insert((a1, 0));
                                e.1 += r1;
                            }
                            if r2 > 0 {
                                let e = totals.entry(a2.0.to_bytes()).or_insert((a2, 0));
                                e.1 += r2;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            close_err = Some(format!("close_dex_position failed: {e}"));
                            break;
                        }
                    }
                }
                if let Some(e) = close_err {
                    dex_mm_close_results.push((item.reply, Err(e)));
                    continue;
                }
                let mut refunded = Vec::new();
                let mut mint_err: Option<String> = None;
                if !totals.is_empty() {
                    match driver_bridge.lock() {
                        Ok(mut g) => {
                            for (_sdk_bytes, (sdk_id, amt_u128)) in totals {
                                if amt_u128 == 0 {
                                    continue;
                                }
                                let Some(denom) = map_sdk_id_to_pq_denom(&sdk_id) else {
                                    tracing::warn!("skipping unmapped refunded SDK asset id");
                                    continue;
                                };
                                let amt = amt_u128.min(u64::MAX as u128) as u64;
                                let mut rseed = [0u8; 32];
                                rand::RngCore::fill_bytes(&mut OsRng, &mut rseed);
                                let note = penumbra_pq_pool::PqNote::new(
                                    asset_id_from_denom(denom),
                                    amt,
                                    item.recipient_addr,
                                    rseed,
                                );
                                match g.pool.insert_bridge_note_commitment(note.commitment()) {
                                    Ok(position) => {
                                        if let Ok(note_bytes) = postcard::to_allocvec(&note) {
                                            refunded.push(DexMmRefundedNote {
                                                denom: denom.to_string(),
                                                amount: amt,
                                                position,
                                                note_hex: hex::encode(note_bytes),
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        mint_err = Some(format!("refund note insert failed: {e}"));
                                        break;
                                    }
                                }
                            }
                            if !refunded.is_empty() {
                                if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
                                    persist_pq_pool_fsync(&g.pq_state_path, &bytes);
                                }
                            }
                        }
                        Err(_) => {
                            mint_err = Some("pq bridge lock poisoned".to_string());
                        }
                    }
                }
                match mint_err {
                    None => dex_mm_close_results.push((
                        item.reply,
                        Ok(DexMmCloseResponse {
                            ok: true,
                            closed,
                            refunded,
                        }),
                    )),
                    Some(e) => dex_mm_close_results.push((item.reply, Err(e))),
                }
            }

            let mut included_tx_blobs: Vec<Vec<u8>> = Vec::new();
            let mut included_v1_txs: Vec<Vec<u8>> = Vec::new();
            let mut included_pq_txs: Vec<Vec<u8>> = Vec::new();
            let mut rejected_v1_keys: Vec<Hash32> = Vec::new();

            // 1. Execute standard Penumbra transactions against real App
            for (tx_bytes, reply) in v1_batch {
                let res = app.deliver_tx_bytes(&tx_bytes).await;
                match res {
                    Ok(events) => {
                        block_ibc_events.extend(events);
                        included_v1_txs.push(tx_bytes.clone());
                        included_tx_blobs.push(tx_bytes);
                        if let Some(r) = reply {
                            let _ = r.send(Ok(()));
                        }
                    }
                    Err(e) => {
                        // full cause chain: the outer context alone ("failed to deliver
                        // transaction") does not say which check refused it
                        let msg = format!("{e:#}");
                        tracing::warn!(error = %msg, "penumbra-1 transaction rejected");
                        rejected_v1_keys.push(
                            penumbra_consensus_simplex::replicated::tx_dedup_key(1, &tx_bytes),
                        );
                        if let Some(r) = reply {
                            let _ = r.send(Err(msg));
                        }
                    }
                }
            }

            // Governance switch (shieldedPoolParams.pqPublicBridgeMintsFrozen): refuse public
            // bridge/IBC mint flows on every network. Consensus-verified deposit mints are unaffected.
            let public_bridge_mints_frozen = {
                use penumbra_sdk_shielded_pool::component::StateReadExt as _;
                driver_storage
                    .latest_snapshot()
                    .get_shielded_pool_params()
                    .await
                    .map(|p| p.pq_public_bridge_mints_frozen)
                    .unwrap_or(false)
            };
            // 2. Execute penumbra-2 PQ transactions & P2RL Syndicate Rollup consensus txs
            // (CheckTx preverify cache + parallel verify for misses)
            enum PreverifiedBatchItem {
                PqTx(PqTransaction, penumbra_pq_pool::TxVerifyMetrics),
                Rollup(
                    penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx,
                    Option<(PqTransaction, penumbra_pq_pool::TxVerifyMetrics)>,
                ),
            }
            let n_pq_batch = pq_batch.len();
            let t_verify_par = Instant::now();
            let mut verify_cache_hits = 0usize;
            let preverified: Vec<Result<PreverifiedBatchItem, String>> =
                if n_pq_batch == 0 {
                    Vec::new()
                } else {
                    let (snap_anchors, snap_min_profile) = match driver_bridge.lock() {
                        Ok(g) => (g.pool.valid_anchors.clone(), g.pool.min_security_profile),
                        Err(_) => (std::collections::BTreeSet::new(), penumbra_pq_pool::SecurityProfile::Classical100),
                    };
                    let mut slots: Vec<Option<Result<PreverifiedBatchItem, String>>> =
                        (0..n_pq_batch).map(|_| None).collect();
                    let mut misses: Vec<(usize, Vec<u8>)> = Vec::new();
                    {
                        let mut cache_guard = driver_preverify_cache.lock().ok();
                        for (idx, (bytes, _, _, _)) in pq_batch.iter().enumerate() {
                            if bytes.starts_with(
                                &penumbra_consensus_simplex::syndicate_rollup::ROLLUP_CONSENSUS_TX_MAGIC,
                            ) {
                                misses.push((idx, bytes.clone()));
                                continue;
                            }
                            let key = blake3_hash(b"penumbra2-pq-preverify", bytes);
                            let hit = cache_guard
                                .as_mut()
                                .and_then(|c| c.take_if_valid(&key, &snap_anchors, snap_min_profile));
                            if let Some((tx, metrics)) = hit {
                                verify_cache_hits += 1;
                                slots[idx] = Some(Ok(PreverifiedBatchItem::PqTx(tx, metrics)));
                            } else {
                                misses.push((idx, bytes.clone()));
                            }
                        }
                    }
                    if !misses.is_empty() {
                        let n_workers = std::thread::available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(4)
                            .min(misses.len())
                            .max(1);
                        let miss_results: Vec<(usize, Result<PreverifiedBatchItem, String>)> =
                            tokio::task::spawn_blocking(move || {
                                let chunk_size = (misses.len() + n_workers - 1) / n_workers;
                                let mut out = Vec::with_capacity(misses.len());
                                std::thread::scope(|s| {
                                    let mut handles = Vec::with_capacity(n_workers);
                                    for chunk in misses.chunks(chunk_size) {
                                        let anchors = &snap_anchors;
                                        handles.push(s.spawn(move || {
                                            chunk
                                                .iter()
                                                .map(|(idx, bytes)| {
                                                    let res = if let Some(decoded_rtx) = penumbra_consensus_simplex::syndicate_rollup::decode_rollup_consensus_tx(bytes) {
                                                        if bytes.len() > MAX_ROLLUP_CONSENSUS_TX_BYTES {
                                                            Err("rollup consensus tx exceeds 1 MiB byte cap".to_string())
                                                        } else {
                                                            match decoded_rtx {
                                                                Ok(rtx) => match &rtx {
                                                                    penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::DepositInbox { deposit_pq_tx_bytes, .. } => {
                                                                        match postcard::from_bytes::<PqTransaction>(deposit_pq_tx_bytes) {
                                                                            Ok(dtx) => penumbra_pq_pool::verify_tx_independent_with_min_profile(
                                                                                &dtx,
                                                                                anchors,
                                                                                snap_min_profile,
                                                                                |_| false,
                                                                            )
                                                                            .map(|dm| PreverifiedBatchItem::Rollup(rtx, Some((dtx, dm))))
                                                                            .map_err(|e| format!("deposit_tx rejected: {e}")),
                                                                            Err(e) => Err(format!("decode deposit PqTransaction: {e:?}")),
                                                                        }
                                                                    }
                                                                    penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx::AddCollator { bond_pq_tx_bytes: Some(btx_bytes), .. } => {
                                                                        match postcard::from_bytes::<PqTransaction>(btx_bytes) {
                                                                            Ok(btx) => penumbra_pq_pool::verify_tx_independent_with_min_profile(
                                                                                &btx,
                                                                                anchors,
                                                                                snap_min_profile,
                                                                                |_| false,
                                                                            )
                                                                            .map(|bm| PreverifiedBatchItem::Rollup(rtx, Some((btx, bm))))
                                                                            .map_err(|e| format!("bond_tx rejected: {e}")),
                                                                            Err(e) => Err(format!("decode bond PqTransaction: {e:?}")),
                                                                        }
                                                                    }
                                                                    _ => Ok(PreverifiedBatchItem::Rollup(rtx, None)),
                                                                },
                                                                Err(e) => Err(e),
                                                            }
                                                        }
                                                    } else if bytes.len() > 512 * 1024 {
                                                        Err("PQ transaction exceeds 512 KB byte cap".to_string())
                                                    } else {
                                                        match postcard::from_bytes::<PqTransaction>(bytes) {
                                                            Ok(tx) => penumbra_pq_pool::verify_tx_independent_with_min_profile(
                                                                &tx,
                                                                anchors,
                                                                snap_min_profile,
                                                                |_| false,
                                                            )
                                                            .map(|metrics| PreverifiedBatchItem::PqTx(tx, metrics))
                                                            .map_err(|e| e.to_string()),
                                                            Err(e) => Err(format!("decode PqTransaction: {e:?}")),
                                                        }
                                                    };
                                                    (*idx, res)
                                                })
                                                .collect::<Vec<_>>()
                                        }));
                                    }
                                    for h in handles {
                                        if let Ok(part) = h.join() {
                                            out.extend(part);
                                        }
                                    }
                                });
                                out
                            })
                            .await
                            .unwrap_or_else(|e| {
                                (0..n_pq_batch)
                                    .map(|i| (i, Err(format!("parallel verify join error: {e}"))))
                                    .collect()
                            });
                        for (idx, res) in miss_results {
                            if idx < slots.len() {
                                slots[idx] = Some(res);
                            }
                        }
                    }
                    slots
                        .into_iter()
                        .map(|s| s.unwrap_or_else(|| Err("missing preverify slot".to_string())))
                        .collect()
                };
            let verify_par_ms = if n_pq_batch > 0 {
                t_verify_par.elapsed().as_secs_f64() * 1000.0
            } else {
                0.0
            };
            let mut commit_ms = 0.0f64;
            let mut dex_ms = 0.0f64;
            let mut batch_tree_start = driver_bridge
                .lock()
                .map(|mut g| {
                    g.pool.set_block_height(next_height);
                    g.pool.state_tree.len()
                })
                .unwrap_or(0);
            let mut batch_any_committed = false;
            let mut encrypted_notes_dirty = false;
            let mut block_had_rollup_tx = false;
            let mut executed_rollup_tx_hashes: Vec<[u8; 32]> = Vec::new();
            let mut rollup_blocks_finalized_this_l1: Vec<(String, u64)> = Vec::new();
            let mut rollup_zk_proofs_verified_this_l1: usize = 0;
            let mut rejected_pq_keys: Vec<Hash32> = Vec::new();
            let mut pq_results: Vec<(
                Option<oneshot::Sender<PqSubmitTxResponse>>,
                Result<(u64, usize), String>,
            )> = Vec::with_capacity(n_pq_batch);
            let mut pending_pq_swap_settlements: Vec<(
                usize,
                TradingPair,
                Amount,
                Amount,
                penumbra_pq_pool::PqAddress,
            )> = Vec::new();
            for ((pq_tx_bytes, pq_encrypted_memos, pq_swap_recipient, pq_reply), pre_res) in
                pq_batch.into_iter().zip(preverified.into_iter())
            {
                let pq_tx_key_for_evict =
                    penumbra_consensus_simplex::tx_dedup_key(2, &pq_tx_bytes);
                let mut dex_swaps_to_route = Vec::new();
                let mut dex_positions_to_open = Vec::new();
                let mut dex_positions_to_close: Vec<Hash32> = Vec::new();
                let mut ibc_packets_to_commit: Vec<(String, u64, [u8; 32], String, u64, u64, u64, String, u64)> =
                    Vec::new();
                let t_commit = Instant::now();
                let apply_res = match pre_res {
                    Err(e) => Err(e),
                    Ok(PreverifiedBatchItem::Rollup(rtx, preverified_dep_tx)) => {
                        block_had_rollup_tx = true;
                        use penumbra_consensus_simplex::syndicate_rollup::RollupConsensusTx;
                        use penumbra_consensus_simplex::syndicate_rollup_zk::{
                            verify_rollup_zk_proof, AdmissionPolicy, RollupZkVerifyContext,
                        };
                        match rtx {
                            RollupConsensusTx::RegisterRollup(mut input) => {
                                match driver_bridge.lock() {
                                    Ok(mut g) => {
                                        input.l1_height = next_height;
                                        if penumbra_pq_pool::PqAddress::from_penumbra2_string(
                                            input.treasury_pq_addr.trim(),
                                        )
                                        .is_none()
                                        {
                                            Err("treasury_pq_addr must be a valid penumbra2 address".to_string())
                                        } else {
                                            let (pinned_denom, pinned_aid) =
                                                resolve_syndicate_bond_asset(&g.launchpad, &input.share_token_id);
                                            match g.syndicate_rollups.register_rollup(input) {
                                                Ok(rec) => {
                                                    if let Some(r) = g.syndicate_rollups.rollups.get_mut(&rec.rollup_id) {
                                                        r.bond_denom = Some(pinned_denom);
                                                        r.bond_asset_id_hex = Some(hex::encode(pinned_aid));
                                                    }
                                                    push_tape(
                                                        &mut g,
                                                        "rollup",
                                                        &rec.rollup_id,
                                                        &rec.share_token_id,
                                                        format!(
                                                            "Registered Syndicate rollup '{}' ({} PQ collators, cap=${:.2})",
                                                            rec.rollup_id,
                                                            rec.collators.len(),
                                                            rec.treasury_escrow_cap_micro as f64 / 1e6
                                                        ),
                                                        None,
                                                    );
                                                    included_pq_txs.push(pq_tx_bytes.clone());
                                                    included_tx_blobs.push(pq_tx_bytes);
                                                    executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                                    Ok((0, 0))
                                                }
                                                Err(e) => Err(e.to_string()),
                                            }
                                        }
                                    }
                                    Err(_) => Err("pq bridge lock poisoned".to_string()),
                                }
                            }
                            RollupConsensusTx::DepositInbox {
                                rollup_id,
                                sender_pq_addr,
                                denom,
                                amount_micro,
                                memo,
                                deposit_note_bytes,
                                deposit_output_index,
                                user_nonce_hex,
                                sender_ek_hex,
                                ..
                            } => {
                                let Some((dep_tx, dep_metrics)) = preverified_dep_tx else {
                                    rejected_pq_keys.push(
                                        penumbra_consensus_simplex::replicated::tx_dedup_key(2, &pq_tx_bytes),
                                    );
                                    pq_results.push((pq_reply, Err("missing preverified deposit tx".to_string())));
                                    continue;
                                };
                                match driver_bridge.lock() {
                                    Ok(mut g) => {
                                        let rid = rollup_id.trim().to_string();
                                        let denom_clean = denom.trim().to_string();
                                        let res = (|| -> Result<(u64, usize), String> {
                                            if !g.syndicate_rollups.rollups.contains_key(&rid) {
                                                return Err(format!("rollup '{rid}' not found"));
                                            }
                                            if denom_clean.is_empty()
                                                || denom_clean.len()
                                                    > penumbra_consensus_simplex::syndicate_rollup::MAX_STR_FIELD_BYTES
                                                || denom_clean.as_bytes().contains(&0)
                                            {
                                                return Err("invalid deposit denom".to_string());
                                            }
                                            if memo.len()
                                                > penumbra_consensus_simplex::syndicate_rollup::MAX_MEMO_BYTES
                                                || memo.as_bytes().contains(&0)
                                            {
                                                return Err("invalid deposit memo".to_string());
                                            }
                                            if penumbra_pq_pool::PqAddress::from_penumbra2_string(
                                                sender_pq_addr.trim(),
                                            )
                                            .is_none()
                                            {
                                                return Err("invalid sender_pq_addr".to_string());
                                            }
                                            if amount_micro == 0 {
                                                return Err("amount_micro must be > 0".to_string());
                                            }
                                            if !dep_tx.body.external_flows.is_empty()
                                                || !dep_tx.body.swaps.is_empty()
                                            {
                                                return Err("deposit_tx cannot carry external_flows or swaps".to_string());
                                            }
                                            crate::rpc_security::check_public_submit_tx_flows(&dep_tx)?;
                                            let dep_note: PqNote =
                                                postcard::from_bytes(&deposit_note_bytes)
                                                    .map_err(|e| format!("decode deposit_note: {e:?}"))?;
                                            let nonce_hex = user_nonce_hex
                                                .as_deref()
                                                .map(str::trim)
                                                .filter(|s| !s.is_empty())
                                                .ok_or_else(|| "user_nonce_hex is mandatory on DepositInbox".to_string())?;
                                            let nonce_raw = hex::decode(nonce_hex)
                                                .map_err(|e| format!("invalid user_nonce_hex: {e}"))?;
                                            let nonce: [u8; 32] = nonce_raw
                                                .try_into()
                                                .map_err(|_| "user_nonce_hex must be 32 bytes".to_string())?;
                                            let sender_ek_clean = penumbra_consensus_simplex::syndicate_rollup::validate_optional_mlkem_ek_hex(sender_ek_hex)
                                                .map_err(|e| e.to_string())?;
                                            let exp_rseed = penumbra_consensus_simplex::syndicate_rollup::derive_rollup_deposit_rseed(
                                                &g.chain_id,
                                                &rid,
                                                sender_pq_addr.trim(),
                                                &memo,
                                                &nonce,
                                                sender_ek_clean.as_deref(),
                                            );
                                            if dep_note.rseed != exp_rseed {
                                                return Err("deposit_note rseed does not bind outer metadata".to_string());
                                            }
                                            let vault_addr =
                                                penumbra_consensus_simplex::syndicate_rollup::rollup_vault_address(
                                                    &g.chain_id,
                                                    &rid,
                                                );
                                            let exp_asset = asset_id_from_denom(&denom_clean);
                                            if dep_note.address != vault_addr
                                                || dep_note.asset_id != exp_asset
                                                || dep_note.amount != amount_micro
                                                || dep_tx
                                                    .body
                                                    .output_commitments
                                                    .get(deposit_output_index)
                                                    != Some(&dep_note.commitment())
                                            {
                                                return Err("deposit_note does not lock exact (denom, amount_micro) to rollup vault_pq_addr".to_string());
                                            }
                                            let out_count = dep_tx.body.output_commitments.len();
                                            let first_pos = g.pool.state_tree.len();
                                            if first_pos.saturating_add(out_count as u64)
                                                > penumbra_pq_pool::tree::MAX_TREE_LEAVES
                                            {
                                                return Err("state tree capacity exceeded".to_string());
                                            }
                                            let mut apply_policy = if mainnet_mode {
                                                penumbra_pq_pool::TxApplyPolicy::mainnet()
                                            } else {
                                                penumbra_pq_pool::TxApplyPolicy::devnet()
                                            };
                                            apply_policy.allow_privileged_mints = false;
                                            let tx_hash = hex::encode(dep_tx.body.effect_hash());
                                            let entry = g
                                                .syndicate_rollups
                                                .deposit_inbox_with_ek(
                                                    &rid,
                                                    sender_pq_addr,
                                                    denom_clean,
                                                    amount_micro,
                                                    memo,
                                                    tx_hash,
                                                    next_height,
                                                    sender_ek_clean,
                                                )
                                                .map_err(|e| e.to_string())?;
                                            if let Err(e) = g.pool.apply_tx_preverified_deferred(
                                                &dep_tx,
                                                apply_policy,
                                                dep_metrics,
                                            ) {
                                                // Roll back inbox entry if pool apply fails.
                                                if let Some(rec) = g.syndicate_rollups.rollups.get_mut(&rid) {
                                                    rec.inbox.pop();
                                                    rec.next_inbox_seq = rec.next_inbox_seq.saturating_sub(1);
                                                    if let Some(p) = rec.pending_inbox_escrow_micro.get_mut(&entry.denom) {
                                                        *p = p.saturating_sub(entry.amount_micro as u128);
                                                        if *p == 0 {
                                                            rec.pending_inbox_escrow_micro.remove(&entry.denom);
                                                        }
                                                    }
                                                    if rec.require_funded_vault {
                                                        rec.treasury_escrow_cap_micro =
                                                            rec.treasury_escrow_cap_micro.saturating_sub(entry.amount_micro);
                                                    }
                                                    rec.sync_vault_summary();
                                                }
                                                return Err(e.to_string());
                                            }
                                            g.pool.flush_deferred_state_tree(batch_tree_start);
                                            batch_tree_start = g.pool.state_tree.len();
                                            batch_any_committed = true;
                                            push_tape(
                                                &mut g,
                                                "rollup",
                                                &rid,
                                                "INBOX",
                                                format!(
                                                    "Rollup '{rid}' inbox #{} deposit {} {}",
                                                    entry.seq, entry.amount_micro, entry.denom
                                                ),
                                                None,
                                            );
                                            included_pq_txs.push(pq_tx_bytes.clone());
                                            included_tx_blobs.push(pq_tx_bytes);
                                            executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                            Ok((first_pos, out_count))
                                        })();
                                        res
                                    }
                                    Err(_) => Err("pq bridge lock poisoned".to_string()),
                                }
                            }
                            RollupConsensusTx::SubmitBlock {
                                mut input,
                                zk_proof_bytes,
                            } => {
                                // NEVER trust wire zk_proof_verified flag.
                                input.zk_proof_verified = false;
                                input.zk_proof_mode = None;
                                input.zk_proof_bytes = None;

                                if rollup_zk_proofs_verified_this_l1 >= MAX_ROLLUP_ZK_PROOFS_PER_BLOCK {
                                    pq_results.push((
                                        pq_reply,
                                        Err("per-block rollup ZK proof budget exceeded".to_string()),
                                    ));
                                    continue;
                                }

                                let rid = input.rollup_id.trim().to_string();
                                let snap_res = match driver_bridge.lock() {
                                    Ok(g) => {
                                        if let Some(rec) = g.syndicate_rollups.rollups.get(&rid) {
                                            // Perform all cheap checks BEFORE expensive ZK proof verification.
                                            if input.rollup_height != rec.rollup_height + 1 {
                                                Err(format!(
                                                    "height mismatch: expected {}, got {}",
                                                    rec.rollup_height + 1,
                                                    input.rollup_height
                                                ))
                                            } else if input.prev_state_root_hex.trim().to_ascii_lowercase() != rec.state_root_hex {
                                                Err("prev_state_root mismatch".to_string())
                                            } else if input.program_id_hex.trim().to_ascii_lowercase() != rec.program_id_hex {
                                                Err("program_id mismatch".to_string())
                                            } else if zk_proof_bytes.is_none() {
                                                Err("rollup requires a verified Ligerito-VM ZK proof for every block".to_string())
                                            } else if input.consumed_inbox_seq < rec.consumed_inbox_seq
                                                || input.consumed_inbox_seq > rec.next_inbox_seq
                                            {
                                                Err(format!(
                                                    "invalid consumed_inbox_seq: prev={}, got={}, max={}",
                                                    rec.consumed_inbox_seq, input.consumed_inbox_seq, rec.next_inbox_seq
                                                ))
                                            } else if input.permissionless_fallback {
                                                if input.next_program_id_hex.is_some() || input.next_collators.is_some() {
                                                    Err("permissionless fallback cannot mutate program_id or collators".to_string())
                                                } else if !rec.is_permissionless_fallback_open(next_height) {
                                                    Err("permissionless fallback not open yet".to_string())
                                                } else {
                                                    let inbox_slice: Vec<_> = rec
                                                        .inbox
                                                        .iter()
                                                        .filter(|e| {
                                                            e.seq > rec.consumed_inbox_seq
                                                                && e.seq <= input.consumed_inbox_seq
                                                        })
                                                        .cloned()
                                                        .collect();
                                                    Ok((
                                                        g.chain_id.clone(),
                                                        rec.program_id_hex.clone(),
                                                        rec.state_root_hex.clone(),
                                                        rec.rollup_height,
                                                        rec.remaining_cap_micro(),
                                                        rec.consumed_inbox_seq,
                                                        inbox_slice,
                                                    ))
                                                }
                                            } else if input.l1_height > next_height
                                                || input.l1_height < next_height.saturating_sub(penumbra_consensus_simplex::syndicate_rollup::MAX_AUTH_L1_HEIGHT_LAG)
                                                || input.l1_height < rec.last_l1_height
                                            {
                                                Err(format!(
                                                    "rollup l1_height {} outside allowed monotonic window ending at {}",
                                                    input.l1_height, next_height
                                                ))
                                            } else {
                                                let col_opt = rec
                                                    .collators
                                                    .iter()
                                                    .find(|c| c.collator_id == input.collator_id && c.active && !c.slashed);
                                                let Some(col) = col_opt else {
                                                    rejected_pq_keys.push(
                                                        penumbra_consensus_simplex::replicated::tx_dedup_key(2, &pq_tx_bytes),
                                                    );
                                                    pq_results.push((pq_reply, Err(format!("unknown or inactive collator '{}'", input.collator_id))));
                                                    continue;
                                                };
                                                let (primary, fallback) = rec.expected_collators(input.l1_height);
                                                let allowed = primary.as_deref() == Some(input.collator_id.as_str())
                                                    || fallback.as_deref() == Some(input.collator_id.as_str());
                                                if !allowed {
                                                    Err(format!("collator '{}' is not authorized Aura leader at L1 height {}", input.collator_id, input.l1_height))
                                                } else if col.is_slot_used(input.sig.slot_idx) {
                                                    Err(format!("WOTS+C slot {} already used", input.sig.slot_idx))
                                                } else {
                                                    let hh = penumbra_consensus_simplex::syndicate_rollup::compute_rollup_header_hash_v2(
                                                        &g.chain_id,
                                                        &rec.rollup_id,
                                                        input.rollup_height,
                                                        input.l1_height,
                                                        &input.prev_state_root_hex,
                                                        &input.new_state_root_hex,
                                                        &input.da_blob_hash_hex,
                                                        &input.program_id_hex,
                                                        &input.collator_id,
                                                        &input.settlement_deltas,
                                                        input.next_program_id_hex.as_deref(),
                                                        input.next_collators.as_deref(),
                                                        input.consumed_inbox_seq,
                                                    );
                                                    if !penumbra_consensus_simplex::syndicate_rollup::verify_collator_sig_for_rollup(
                                                        &g.chain_id,
                                                        &rec.rollup_id,
                                                        col.entity_id,
                                                        col.wots_epoch,
                                                        &col.wots_root_hex,
                                                        &hh,
                                                        &input.sig,
                                                    ) {
                                                        Err("invalid collator PQ WOTS+C signature".to_string())
                                                    } else {
                                                        let inbox_slice: Vec<_> = rec
                                                            .inbox
                                                            .iter()
                                                            .filter(|e| {
                                                                e.seq > rec.consumed_inbox_seq
                                                                    && e.seq <= input.consumed_inbox_seq
                                                            })
                                                            .cloned()
                                                            .collect();
                                                        Ok((
                                                            g.chain_id.clone(),
                                                            rec.program_id_hex.clone(),
                                                            rec.state_root_hex.clone(),
                                                            rec.rollup_height,
                                                            rec.remaining_cap_micro(),
                                                            rec.consumed_inbox_seq,
                                                            inbox_slice,
                                                        ))
                                                    }
                                                }
                                            }
                                        } else {
                                            Err(format!("rollup '{rid}' not found"))
                                        }
                                    }
                                    Err(_) => Err("pq bridge lock poisoned".to_string()),
                                };

                                match snap_res {
                                    Err(e) => Err(e),
                                    Ok(snap) => {
                                        rollup_zk_proofs_verified_this_l1 += 1;
                                        let verified_opt = if let Some(raw_proof) = zk_proof_bytes {
                                            let chain_c = snap.0.clone();
                                            let rid_c = rid.clone();
                                            let exp_prog = snap.1.clone();
                                            let exp_prev = snap.2.clone();
                                            let rem_cap = snap.4;
                                            let prev_inbox_seq = snap.5;
                                            let inbox_slice = snap.6.clone();
                                            let new_inbox_seq = input.consumed_inbox_seq;
                                            let new_root = input.new_state_root_hex.clone();
                                            let da_hash = input.da_blob_hash_hex.clone();
                                            let r_height = input.rollup_height;
                                            let deltas = input.settlement_deltas.clone();
                                            let next_prog = input.next_program_id_hex.clone();
                                            let next_cols = input.next_collators.clone();
                                            match tokio::task::spawn_blocking(move || {
                                                let ctx = RollupZkVerifyContext {
                                                    chain_id: &chain_c,
                                                    rollup_id: &rid_c,
                                                    expected_program_id_hex: &exp_prog,
                                                    expected_prev_state_root_hex: &exp_prev,
                                                    new_state_root_hex: &new_root,
                                                    da_blob_hash_hex: &da_hash,
                                                    rollup_height: r_height,
                                                    remaining_cap_micro: rem_cap,
                                                    settlement_deltas: &deltas,
                                                    next_program_id_hex: next_prog.as_deref(),
                                                    next_collators: next_cols.as_deref(),
                                                    prev_consumed_inbox_seq: prev_inbox_seq,
                                                    new_consumed_inbox_seq: new_inbox_seq,
                                                    consumed_inbox_entries: &inbox_slice,
                                                };
                                                verify_rollup_zk_proof(
                                                    &ctx,
                                                    &raw_proof,
                                                    AdmissionPolicy::Release128,
                                                )
                                            })
                                            .await
                                            {
                                                Ok(Ok(v)) => Ok(Some(v)),
                                                Ok(Err(e)) => Err(format!("ZK proof rejected: {e}")),
                                                Err(e) => Err(format!("zk verify task panic: {e}")),
                                            }
                                        } else {
                                            Ok(None)
                                        };

                                        match verified_opt {
                                            Err(e) => Err(e),
                                            Ok(v_opt) => {
                                                let verified_batch_words =
                                                    v_opt.as_ref().map(|v| v.batch_words.clone());
                                                let verified_new_state_words =
                                                    v_opt.as_ref().map(|v| v.new_state_words.clone());
                                                if let Some(v) = v_opt {
                                                    input.zk_proof_verified = true;
                                                    input.zk_proof_mode = Some(v.mode);
                                                    input.zk_proof_bytes = Some(v.proof_bytes);
                                                }
                                                match driver_bridge.lock() {
                                                    Ok(mut g) => {
                                                        let state_ok = g
                                                            .syndicate_rollups
                                                            .rollups
                                                            .get(&rid)
                                                            .map(|rec| {
                                                                rec.program_id_hex == snap.1
                                                                    && rec.state_root_hex == snap.2
                                                                    && rec.rollup_height == snap.3
                                                                    && rec.remaining_cap_micro() == snap.4
                                                                    && rec.consumed_inbox_seq == snap.5
                                                            })
                                                            .unwrap_or(false);
                                                        let nonzero_deltas = input
                                                            .settlement_deltas
                                                            .iter()
                                                            .filter(|d| d.amount_micro > 0)
                                                            .count() as u64;
                                                        let tree_ok = g
                                                            .pool
                                                            .state_tree
                                                            .len()
                                                            .saturating_add(nonzero_deltas)
                                                            <= penumbra_pq_pool::tree::MAX_TREE_LEAVES;
                                                        if !state_ok {
                                                            Err("rollup state changed concurrently during ZK proof verification; retry".to_string())
                                                        } else if !tree_ok {
                                                            Err("state tree capacity exceeded for settlement deltas".to_string())
                                                        } else {
                                                            let chain_id_cur = g.chain_id.clone();
                                                            match g.syndicate_rollups.submit_block_with_context(
                                                                &chain_id_cur,
                                                                next_height,
                                                                input,
                                                            ) {
                                                                Ok(header) => {
                                                                    let mut disbursed = Vec::new();
                                                                    if header.finalized {
                                                                        if let Some(bw) = verified_batch_words {
                                                                            g.syndicate_rollups.record_da_batch(
                                                                                &header.rollup_id,
                                                                                header.rollup_height,
                                                                                bw,
                                                                                None,
                                                                            );
                                                                        }
                                                                        if let Some(sw) = verified_new_state_words {
                                                                            g.syndicate_rollups.record_verified_state_words(
                                                                                &header.rollup_id,
                                                                                sw,
                                                                            );
                                                                        }
                                                                        // Every non-zero delta was pre-validated & deducted atomically in submit_block_with_context.
                                                                        for (d_idx, delta) in header.settlement_deltas.iter().enumerate() {
                                                                            if delta.amount_micro == 0 {
                                                                                continue;
                                                                            }
                                                                            let recip_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(
                                                                                delta.recipient_pq_addr.trim(),
                                                                            )
                                                                            .expect("pre-validated recipient_pq_addr");
                                                                            let denom_clean = delta.denom.trim();
                                                                            let rseed = blake3_hash(
                                                                                b"penumbra2-voc-settlement-rseed-v1",
                                                                                format!(
                                                                                    "{}:{}:{}:{}:{}",
                                                                                    chain_id_cur,
                                                                                    header.rollup_id,
                                                                                    header.rollup_height,
                                                                                    d_idx,
                                                                                    header.header_hash_hex
                                                                                )
                                                                                .as_bytes(),
                                                                            );
                                                                            let note = PqNote::new(
                                                                                asset_id_from_denom(denom_clean),
                                                                                delta.amount_micro,
                                                                                recip_addr,
                                                                                rseed,
                                                                            );
                                                                            let pos = g
                                                                                .pool
                                                                                .insert_bridge_note_commitment_deferred(note.commitment())
                                                                                .expect("pre-checked tree capacity");
                                                                            push_encrypted_note_memo_with_ek(
                                                                                &mut g,
                                                                                denom_clean,
                                                                                &note,
                                                                                pos,
                                                                                delta.recipient_ek_hex.as_deref(),
                                                                            );
                                                                            encrypted_notes_dirty = true;
                                                                            batch_any_committed = true;
                                                                            disbursed.push(penumbra_consensus_simplex::syndicate_rollup::DisbursedSettlement {
                                                                                delta_index: d_idx,
                                                                                recipient_pq_addr: delta.recipient_pq_addr.clone(),
                                                                                denom: denom_clean.to_string(),
                                                                                amount_micro: delta.amount_micro,
                                                                                note_position: pos,
                                                                                note_commitment_hex: hex::encode(note.commitment()),
                                                                            });
                                                                        }
                                                                        if !disbursed.is_empty() {
                                                                            if let Some(rec) = g.syndicate_rollups.rollups.get_mut(&header.rollup_id) {
                                                                                if let Some(stored_blk) = rec
                                                                                    .finalized_blocks
                                                                                    .iter_mut()
                                                                                    .rev()
                                                                                    .find(|b| b.rollup_height == header.rollup_height)
                                                                                {
                                                                                    stored_blk.disbursed_settlements = disbursed.clone();
                                                                                }
                                                                            }
                                                                        }
                                                                        if batch_any_committed
                                                                            && g.pool.state_tree.len() > batch_tree_start
                                                                        {
                                                                            g.pool.flush_deferred_state_tree(batch_tree_start);
                                                                            batch_tree_start = g.pool.state_tree.len();
                                                                        }
                                                                        rollup_blocks_finalized_this_l1.push((
                                                                            header.rollup_id.clone(),
                                                                            header.rollup_height,
                                                                        ));
                                                                    }
                                                                    push_tape(
                                                                        &mut g,
                                                                        "rollup",
                                                                        &header.rollup_id,
                                                                        &header.collator_id,
                                                                        format!(
                                                                            "Rollup '{}' #{} (deltas={}, disbursed={})",
                                                                            header.rollup_id,
                                                                            header.rollup_height,
                                                                            header.settlement_deltas.len(),
                                                                            disbursed.len(),
                                                                        ),
                                                                        None,
                                                                    );
                                                                    included_pq_txs.push(pq_tx_bytes.clone());
                                                                    included_tx_blobs.push(pq_tx_bytes);
                                                                    executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                                                    Ok((header.rollup_height, disbursed.len()))
                                                                }
                                                                Err(e) => Err(e.to_string()),
                                                            }
                                                        }
                                                    }
                                                    Err(_) => Err("pq bridge lock poisoned".to_string()),
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            RollupConsensusTx::ForceExit { rollup_id, inbox_seq } => {
                                match driver_bridge.lock() {
                                    Ok(mut g) => {
                                        let res = (|| -> Result<(u64, usize), String> {
                                            let validated = g
                                                .syndicate_rollups
                                                .validate_force_exit(&rollup_id, inbox_seq, next_height)
                                                .map_err(|e| e.to_string())?;
                                            let recip_addr = penumbra_pq_pool::PqAddress::from_penumbra2_string(
                                                validated.sender_pq_addr.trim(),
                                            )
                                            .ok_or_else(|| "invalid sender_pq_addr on inbox entry".to_string())?;
                                            if g.pool.state_tree.len().saturating_add(1)
                                                > penumbra_pq_pool::tree::MAX_TREE_LEAVES
                                            {
                                                return Err("state tree capacity exceeded".to_string());
                                            }
                                            let committed = g
                                                .syndicate_rollups
                                                .commit_force_exit(&rollup_id, inbox_seq, next_height)
                                                .map_err(|e| e.to_string())?;
                                            let rseed = blake3_hash(
                                                b"penumbra2-voc-force-exit-rseed-v1",
                                                format!("{}:{}:{inbox_seq}", g.chain_id, rollup_id.trim()).as_bytes(),
                                            );
                                            let note = PqNote::new(
                                                asset_id_from_denom(&committed.denom),
                                                committed.amount_micro,
                                                recip_addr,
                                                rseed,
                                            );
                                            let pos = g
                                                .pool
                                                .insert_bridge_note_commitment_deferred(note.commitment())
                                                .map_err(|e| format!("force-exit note insert failed: {e}"))?;
                                            push_encrypted_note_memo_with_ek(
                                                &mut g,
                                                &committed.denom,
                                                &note,
                                                pos,
                                                committed.sender_ek_hex.as_deref(),
                                            );
                                            encrypted_notes_dirty = true;
                                            g.pool.flush_deferred_state_tree(batch_tree_start);
                                            batch_tree_start = g.pool.state_tree.len();
                                            batch_any_committed = true;
                                            push_tape(
                                                &mut g,
                                                "rollup",
                                                rollup_id.trim(),
                                                "EXIT",
                                                format!("ForceExit '{}' inbox #{}", rollup_id.trim(), inbox_seq),
                                                None,
                                            );
                                            included_pq_txs.push(pq_tx_bytes.clone());
                                            included_tx_blobs.push(pq_tx_bytes);
                                            executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                            Ok((pos, 1))
                                        })();
                                        res
                                    }
                                    Err(_) => Err("pq bridge lock poisoned".to_string()),
                                }
                            }
                            RollupConsensusTx::AddCollator {
                                rollup_id,
                                mut collator,
                                bond_pq_tx_bytes,
                                bond_note_bytes,
                                bond_output_index,
                            } => {
                                match driver_bridge.lock() {
                                    Ok(mut g) => {
                                        let rid = rollup_id.trim().to_string();
                                        let res = (|| -> Result<(u64, usize), String> {
                                            let min_bond = g
                                                .syndicate_rollups
                                                .rollups
                                                .get(&rid)
                                                .map(|r| (r.share_token_id.clone(), r.min_collator_bond_micro))
                                                .ok_or_else(|| format!("rollup '{rid}' not found"))?;
                                            collator.clear_private_bond_fields();
                                            let mut first_pos = g.pool.state_tree.len();
                                            let mut out_count = 0usize;
                                            if min_bond.1 > 0 || bond_pq_tx_bytes.is_some() {
                                                let Some((btx, bmetrics)) = preverified_dep_tx else {
                                                    return Err("bond_tx required when min_collator_bond_micro > 0".to_string());
                                                };
                                                let nb = bond_note_bytes
                                                    .as_deref()
                                                    .ok_or_else(|| "missing bond_note_bytes".to_string())?;
                                                if !btx.body.external_flows.is_empty() || !btx.body.swaps.is_empty() {
                                                    return Err("bond_tx cannot carry external_flows or swaps".to_string());
                                                }
                                                crate::rpc_security::check_public_submit_tx_flows(&btx)?;
                                                let bond_note: PqNote = postcard::from_bytes(nb)
                                                    .map_err(|e| format!("decode bond_note: {e:?}"))?;
                                                let bond_vault = penumbra_consensus_simplex::syndicate_rollup::rollup_bond_vault_address(
                                                    &g.chain_id,
                                                    &rid,
                                                );
                                                let (bond_denom, bond_asset_id, needs_pin) = g
                                                    .syndicate_rollups
                                                    .rollups
                                                    .get(&rid)
                                                    .map(|r| {
                                                        let (bd, aid) = resolve_rollup_bond_asset(&g.launchpad, r);
                                                        (bd, aid, r.bond_denom.is_none())
                                                    })
                                                    .unwrap_or_else(|| {
                                                        let (bd, aid) = resolve_syndicate_bond_asset(&g.launchpad, &min_bond.0);
                                                        (bd, aid, false)
                                                    });
                                                if bond_note.address != bond_vault
                                                    || bond_note.asset_id != bond_asset_id
                                                    || bond_note.amount != collator.bond_micro
                                                    || btx.body.output_commitments.get(bond_output_index)
                                                        != Some(&bond_note.commitment())
                                                {
                                                    return Err("bond_note does not lock exact share coin bond to keyless bond vault".to_string());
                                                }
                                                out_count = btx.body.output_commitments.len();
                                                if first_pos.saturating_add(out_count as u64)
                                                    > penumbra_pq_pool::tree::MAX_TREE_LEAVES
                                                {
                                                    return Err("state tree capacity exceeded".to_string());
                                                }
                                                let mut apply_policy = if mainnet_mode {
                                                    penumbra_pq_pool::TxApplyPolicy::mainnet()
                                                } else {
                                                    penumbra_pq_pool::TxApplyPolicy::devnet()
                                                };
                                                apply_policy.allow_privileged_mints = false;
                                                collator.bond_locked_on_l1 = true;
                                                collator.bond_tx_hash = Some(hex::encode(btx.body.effect_hash()));
                                                collator.bond_position = Some(first_pos.saturating_add(bond_output_index as u64));
                                                g.syndicate_rollups
                                                    .add_collator(&rid, collator)
                                                    .map_err(|e| e.to_string())?;
                                                if let Err(e) = g.pool.apply_tx_preverified_deferred(&btx, apply_policy, bmetrics) {
                                                    if let Some(rec) = g.syndicate_rollups.rollups.get_mut(&rid) {
                                                        rec.collators.pop();
                                                    }
                                                    return Err(e.to_string());
                                                }
                                                if needs_pin {
                                                    if let Some(rec) = g.syndicate_rollups.rollups.get_mut(&rid) {
                                                        rec.bond_denom = Some(bond_denom);
                                                        rec.bond_asset_id_hex = Some(hex::encode(bond_asset_id));
                                                    }
                                                }
                                                g.pool.flush_deferred_state_tree(batch_tree_start);
                                                batch_tree_start = g.pool.state_tree.len();
                                                batch_any_committed = true;
                                            } else {
                                                g.syndicate_rollups
                                                    .add_collator(&rid, collator)
                                                    .map_err(|e| e.to_string())?;
                                                first_pos = 0;
                                            }
                                            included_pq_txs.push(pq_tx_bytes.clone());
                                            included_tx_blobs.push(pq_tx_bytes);
                                            executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                            Ok((first_pos, out_count))
                                        })();
                                        res
                                    }
                                    Err(_) => Err("pq bridge lock poisoned".to_string()),
                                }
                            }
                            RollupConsensusTx::RequestUnbond {
                                rollup_id,
                                collator_id,
                                sig,
                            } => match driver_bridge.lock() {
                                Ok(mut g) => {
                                    let cid = g.chain_id.clone();
                                    match g.syndicate_rollups.request_unbond(
                                        &cid,
                                        &rollup_id,
                                        &collator_id,
                                        &sig,
                                        next_height,
                                    ) {
                                        Ok(pend) => {
                                            included_pq_txs.push(pq_tx_bytes.clone());
                                            included_tx_blobs.push(pq_tx_bytes);
                                            executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                            Ok((pend.ready_l1_height, 0))
                                        }
                                        Err(e) => Err(e.to_string()),
                                    }
                                }
                                Err(_) => Err("pq bridge lock poisoned".to_string()),
                            },
                            RollupConsensusTx::ClaimUnbond {
                                rollup_id,
                                collator_id,
                            } => match driver_bridge.lock() {
                                Ok(mut g) => {
                                    let rid = rollup_id.trim().to_string();
                                    let res = (|| -> Result<(u64, usize), String> {
                                        // Pre-check tree capacity & payout address BEFORE mutating pending_unbonds.
                                        let needs_mint = g
                                            .syndicate_rollups
                                            .rollups
                                            .get(&rid)
                                            .and_then(|r| r.pending_unbonds.iter().find(|u| u.collator_id == collator_id.trim()))
                                            .map(|u| (u.bond_locked_on_l1 && u.bond_micro > 0, u.pq_payout_addr.clone()));
                                        let prevalidated_recip = if let Some((true, addr)) = needs_mint {
                                            if g.pool
                                                .state_tree
                                                .len()
                                                .checked_add(1)
                                                .map_or(true, |end| end > penumbra_pq_pool::tree::MAX_TREE_LEAVES)
                                            {
                                                return Err("state tree full".to_string());
                                            }
                                            let recip = penumbra_pq_pool::PqAddress::from_penumbra2_string(addr.trim())
                                                .ok_or_else(|| "invalid collator pq_payout_addr".to_string())?;
                                            Some(recip)
                                        } else {
                                            None
                                        };
                                        let (share_tok, pend) = g
                                            .syndicate_rollups
                                            .claim_unbond(&rid, &collator_id, next_height)
                                            .map_err(|e| e.to_string())?;
                                        let mut out_pos = 0u64;
                                        let mut out_cnt = 0usize;
                                        if let Some(recip) = prevalidated_recip {
                                            let (bond_denom, bond_asset_id) = g
                                                .syndicate_rollups
                                                .rollups
                                                .get(&rid)
                                                .map(|r| resolve_rollup_bond_asset(&g.launchpad, r))
                                                .unwrap_or_else(|| resolve_syndicate_bond_asset(&g.launchpad, &share_tok));
                                            let rseed = blake3_hash(
                                                b"penumbra2-rollup-bond-unbond-rseed-v1",
                                                format!("{}:{}:{}:{}", g.chain_id, rid, pend.collator_id, next_height)
                                                    .as_bytes(),
                                            );
                                            let note = PqNote::new(
                                                bond_asset_id,
                                                pend.bond_micro,
                                                recip,
                                                rseed,
                                            );
                                            let pos = g
                                                .pool
                                                .insert_bridge_note_commitment_deferred(note.commitment())
                                                .map_err(|e| e.to_string())?;
                                            push_encrypted_note_memo(&mut g, &bond_denom, &note, pos);
                                            encrypted_notes_dirty = true;
                                            g.pool.flush_deferred_state_tree(batch_tree_start);
                                            batch_tree_start = g.pool.state_tree.len();
                                            batch_any_committed = true;
                                            out_pos = pos;
                                            out_cnt = 1;
                                        }
                                        included_pq_txs.push(pq_tx_bytes.clone());
                                        included_tx_blobs.push(pq_tx_bytes);
                                        executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                        Ok((out_pos, out_cnt))
                                    })();
                                    res
                                }
                                Err(_) => Err("pq bridge lock poisoned".to_string()),
                            },
                            RollupConsensusTx::SubmitEquivocation {
                                rollup_id,
                                rollup_height,
                                collator_id,
                                header_a,
                                sig_a,
                                header_b,
                                sig_b,
                            } => match driver_bridge.lock() {
                                Ok(mut g) => {
                                    let cid = g.chain_id.clone();
                                    let rid = rollup_id.trim().to_string();
                                    let precheck = (|| -> Result<(), String> {
                                        if let Some(r) = g.syndicate_rollups.rollups.get(&rid) {
                                            let c_opt = r.collators.iter().find(|c| c.collator_id == collator_id.trim());
                                            let u_opt = r.pending_unbonds.iter().find(|u| u.collator_id == collator_id.trim());
                                            let locked_bond = c_opt.map_or(false, |c| c.bond_locked_on_l1 && c.bond_micro > 0)
                                                || u_opt.map_or(false, |u| u.bond_locked_on_l1 && u.bond_micro > 0);
                                            if locked_bond {
                                                if g.pool
                                                    .state_tree
                                                    .len()
                                                    .checked_add(1)
                                                    .map_or(true, |end| end > penumbra_pq_pool::tree::MAX_TREE_LEAVES)
                                                {
                                                    return Err("state tree full".to_string());
                                                }
                                            }
                                        }
                                        Ok(())
                                    })();
                                    if let Err(e) = precheck {
                                        Err(e)
                                    } else {
                                        match g.syndicate_rollups.submit_equivocation(
                                            &cid,
                                            &rid,
                                            rollup_height,
                                            &collator_id,
                                            &header_a,
                                            &sig_a,
                                            &header_b,
                                            &sig_b,
                                            next_height,
                                        ) {
                                            Ok((share_tok, treasury_addr, slashed_bond, locked)) => {
                                                if locked && slashed_bond > 0 {
                                                    // Fall back to deterministic keyless burn address if a legacy
                                                    // rollup lacks a valid treasury_pq_addr so slashing is never blocked.
                                                    let recip = penumbra_pq_pool::PqAddress::from_penumbra2_string(
                                                        treasury_addr.trim(),
                                                    )
                                                    .unwrap_or_else(|| {
                                                        penumbra_consensus_simplex::syndicate_rollup::rollup_bond_vault_address(
                                                            &cid,
                                                            &format!("slash-burn:{rid}"),
                                                        )
                                                    });
                                                    let (pinned_denom, pinned_aid) = g
                                                        .syndicate_rollups
                                                        .rollups
                                                        .get(&rid)
                                                        .and_then(|r| {
                                                            let d = r.bond_denom.clone()?;
                                                            let h = r.bond_asset_id_hex.as_deref()?;
                                                            let raw = hex::decode(h).ok()?;
                                                            let arr: Hash32 = raw.try_into().ok()?;
                                                            Some((d, arr))
                                                        })
                                                        .unwrap_or_else(|| {
                                                            resolve_syndicate_bond_asset(&g.launchpad, &share_tok)
                                                        });
                                                    let (bond_denom, bond_asset_id) = (pinned_denom, pinned_aid);
                                                    let rseed = blake3_hash(
                                                        b"penumbra2-rollup-bond-slash-rseed-v1",
                                                        format!("{cid}:{rid}:{collator_id}:{rollup_height}:{next_height}")
                                                            .as_bytes(),
                                                    );
                                                    let note = PqNote::new(
                                                        bond_asset_id,
                                                        slashed_bond,
                                                        recip,
                                                        rseed,
                                                    );
                                                    if let Ok(pos) = g
                                                        .pool
                                                        .insert_bridge_note_commitment_deferred(note.commitment())
                                                    {
                                                        push_encrypted_note_memo(&mut g, &bond_denom, &note, pos);
                                                        encrypted_notes_dirty = true;
                                                        g.pool.flush_deferred_state_tree(batch_tree_start);
                                                        batch_tree_start = g.pool.state_tree.len();
                                                        batch_any_committed = true;
                                                        g.syndicate_rollups.set_last_equivocation_slash_tx(
                                                            &rid,
                                                            format!("consensus-slash:{next_height}:{pos}"),
                                                        );
                                                    }
                                                }
                                                included_pq_txs.push(pq_tx_bytes.clone());
                                                included_tx_blobs.push(pq_tx_bytes);
                                                executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                                Ok((rollup_height, 0))
                                            }
                                            Err(e) => Err(e.to_string()),
                                        }
                                    }
                                }
                                Err(_) => Err("pq bridge lock poisoned".to_string()),
                            },
                        }
                    }
                    Ok(PreverifiedBatchItem::PqTx(pq_tx, verify_metrics)) => {
                        match driver_bridge.lock() {
                            Ok(mut g) => {
                                let first_pos = g.pool.state_tree.len();
                                let prev_ibc_len = g.pool.pending_ibcv1_packets.len();
                                let out_count = pq_tx.body.output_commitments.len();
                                let mut apply_policy = if mainnet_mode {
                                    penumbra_pq_pool::TxApplyPolicy::mainnet()
                                } else {
                                    penumbra_pq_pool::TxApplyPolicy::devnet()
                                };
                                // Unconditionally forbid self-claimed privileged mints and unverified
                                // swap/auction mints on public /submit_tx batches.
                                apply_policy.allow_privileged_mints = false;
                                if public_bridge_mints_frozen {
                                    apply_policy.allow_privileged_mints = false;
                                }
                                let flow_check = crate::rpc_security::check_public_submit_tx_flows(&pq_tx);
                                let mut reserve_err: Option<String> = flow_check.err();
                                let mut consumed_closed_pids: Vec<String> = Vec::new();
                                if reserve_err.is_none() {
                                    for flow in &pq_tx.body.external_flows {
                                        if let ExternalValueFlow::IbcV2EvmBurn {
                                            evm_chain_id,
                                            token_contract,
                                            asset_id,
                                            ..
                                        } = flow
                                        {
                                            if let Err(e) = validate_ibcv2_evm_burn_flow(
                                                *evm_chain_id,
                                                *token_contract,
                                                *asset_id,
                                            ) {
                                                reserve_err = Some(e);
                                                break;
                                            }
                                        }
                                    }
                                }
                                if reserve_err.is_none() {
                                    for flow in &pq_tx.body.external_flows {
                                        if let ExternalValueFlow::DexPositionWithdraw {
                                            position_id,
                                            asset_1,
                                            asset_2,
                                            r1,
                                            r2,
                                            ..
                                        } = flow
                                        {
                                            let pid_hex = hex::encode(position_id);
                                            match g.closed_dex_reserves.get(&pid_hex) {
                                                Some(&(rec_a1, rec_r1, rec_a2, rec_r2)) => {
                                                    let ok_fwd = *asset_1 == rec_a1
                                                        && *asset_2 == rec_a2
                                                        && *r1 <= rec_r1
                                                        && *r2 <= rec_r2;
                                                    let ok_rev = *asset_1 == rec_a2
                                                        && *asset_2 == rec_a1
                                                        && *r1 <= rec_r2
                                                        && *r2 <= rec_r1;
                                                    if !ok_fwd && !ok_rev {
                                                        reserve_err = Some(format!(
                                                            "DexPositionWithdraw exceeds verified closed reserves for {pid_hex}"
                                                        ));
                                                        break;
                                                    }
                                                    consumed_closed_pids.push(pid_hex);
                                                }
                                                None => {
                                                    reserve_err = Some(format!(
                                                        "DexPositionWithdraw rejected: no verified closed DEX position reserves recorded for {pid_hex}"
                                                    ));
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                // Height is already synced on both `gov_registry` and `compute` via `set_block_height`.
                                let commit_res = match reserve_err {
                                    Some(e) => Err(penumbra_pq_pool::PqPoolError::ConstraintUnsatisfied(e)),
                                    None => g.pool.apply_tx_preverified_deferred(&pq_tx, apply_policy, verify_metrics),
                                };
                                match commit_res {
                                    Ok(_) => {
                                            if !consumed_closed_pids.is_empty() {
                                                for pid_hex in consumed_closed_pids {
                                                    g.closed_dex_reserves.remove(&pid_hex);
                                                }
                                                persist_closed_dex_reserves(&g);
                                            }
                                            g.pool.flush_deferred_state_tree(batch_tree_start);
                                            batch_tree_start = g.pool.state_tree.len();
                                            batch_any_committed = true;
                                            if !pq_encrypted_memos.is_empty() {
                                                for (idx, cm) in pq_tx
                                                    .body
                                                    .output_commitments
                                                    .iter()
                                                    .enumerate()
                                                {
                                                    if let Some(memo_hex) =
                                                        pq_encrypted_memos.get(idx)
                                                    {
                                                        let m_trimmed = memo_hex.trim();
                                                        if !m_trimmed.is_empty()
                                                            && m_trimmed.len() <= 8192
                                                            && m_trimmed.len() % 2 == 0
                                                            && m_trimmed.bytes().all(|b| b.is_ascii_hexdigit())
                                                            && idx < 64
                                                        {
                                                            g.encrypted_notes.push(
                                                                PqEncryptedNoteEntry {
                                                                    position: first_pos
                                                                        .saturating_add(idx as u64),
                                                                    height: next_height,
                                                                    commitment_hex: hex::encode(cm),
                                                                    memo_hex: m_trimmed
                                                                        .to_string(),
                                                                },
                                                            );
                                                            cap_encrypted_notes(&mut g.encrypted_notes);
                                                            g.encrypted_notes_dirty = true;
                                                            encrypted_notes_dirty = true;
                                                        }
                                                    }
                                                }
                                            }
                                            for pkt in &g.pool.pending_ibcv1_packets[prev_ibc_len..] {
                                                let ics20_json =
                                                    String::from_utf8_lossy(&pkt.ics20_json_bytes())
                                                        .into_owned();
                                                ibc_packets_to_commit.push((
                                                    pkt.channel_id.clone(),
                                                    pkt.sequence,
                                                    pkt.ics20_commitment_hash(),
                                                    ics20_json,
                                                    pkt.timeout_revision_number,
                                                    pkt.timeout_height,
                                                    pkt.timeout_timestamp,
                                                    pkt.denom.clone(),
                                                    pkt.amount,
                                                ));
                                            }
                                            for sw in &pq_tx.body.swaps {
                                                if let (Some(a1), Some(a2)) = (
                                                    map_pq_asset_to_sdk_id(&sw.asset_1),
                                                    map_pq_asset_to_sdk_id(&sw.asset_2),
                                                ) {
                                                    if a1 != a2 {
                                                        dex_swaps_to_route.push((
                                                            a1,
                                                            a2,
                                                            sw.delta_1_i,
                                                            sw.delta_2_i,
                                                        ));
                                                    }
                                                }
                                            }
                                            for flow in &pq_tx.body.external_flows {
                                                match flow {
                                                    ExternalValueFlow::DexPositionOpen {
                                                        asset_1,
                                                        asset_2,
                                                        r1,
                                                        r2,
                                                        p,
                                                        q,
                                                        fee_bps,
                                                        nonce,
                                                        ..
                                                    } => {
                                                        if let (Some(a1), Some(a2)) = (
                                                            map_pq_asset_to_sdk_id(asset_1),
                                                            map_pq_asset_to_sdk_id(asset_2),
                                                        ) {
                                                            if a1 != a2 {
                                                                dex_positions_to_open.push((
                                                                    a1, a2, *r1, *r2, *p, *q, *fee_bps, *nonce,
                                                                ));
                                                                let _gauge_sym = g
                                                                    .tournament
                                                                    .gauges
                                                                    .keys()
                                                                    .find(|sym| {
                                                                        let aid = asset_id_from_denom(sym);
                                                                        aid == *asset_1 || aid == *asset_2
                                                                    })
                                                                    .cloned()
                                                                    .unwrap_or_else(|| "USDC".to_string());
                                                                // Do NOT credit LQT LP executions on DexPositionOpen before real fills occur
                                                                // (prevents 50%-fee unfillable off-market LP reward farming!).
                                                                let _ = (nonce, fee_bps, asset_1, asset_2);
                                                            }
                                                        }
                                                    }
                                                    ExternalValueFlow::DexPositionClose {
                                                        position_id,
                                                        ..
                                                    } => {
                                                        dex_positions_to_close.push(*position_id);
                                                    }
                                                    ExternalValueFlow::LqtVote {
                                                        incentivized_asset,
                                                        voting_power,
                                                        vote_nullifier,
                                                        ..
                                                    } => {
                                                        let gauge_sym = g
                                                            .tournament
                                                            .gauges
                                                            .keys()
                                                            .find(|sym| {
                                                                asset_id_from_denom(sym) == *incentivized_asset
                                                            })
                                                            .cloned()
                                                            .unwrap_or_else(|| "USDC".to_string());
                                                        let nf_hex = hex::encode(&vote_nullifier[..8]);
                                                        if let Ok(entry) = g.tournament.cast_vote(
                                                            format!("pq_{nf_hex}"),
                                                            &gauge_sym,
                                                            *voting_power,
                                                            &nf_hex,
                                                        ) {
                                                            push_tape(
                                                                &mut g,
                                                                "tournament",
                                                                &entry.voted_asset,
                                                                "UM",
                                                                format!(
                                                                    "ZK LQT epoch #{} vote: {} power -> {}",
                                                                    entry.epoch, entry.voting_power, entry.voted_asset
                                                                ),
                                                                None,
                                                            );
                                                        }
                                                    }
                                                    ExternalValueFlow::EscrowOpen {
                                                        escrow_id,
                                                        amount,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "escrow",
                                                            &hex::encode(&escrow_id[..6]),
                                                            "PQ",
                                                            format!(
                                                                "Shielded EscrowOpen {} ({} base units locked on-chain)",
                                                                hex::encode(&escrow_id[..6]),
                                                                amount
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::DaPin {
                                                        blob_hash,
                                                        bucket,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "da",
                                                            &hex::encode(&blob_hash[..6]),
                                                            "UM",
                                                            format!(
                                                                "Shielded ZODA DA Pin {} ({} bucket, {} uUM refundable deposit)",
                                                                hex::encode(&blob_hash[..6]),
                                                                bucket.label(),
                                                                bucket.deposit_uum()
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::DaUnpin {
                                                        blob_hash,
                                                        bucket,
                                                        ..
                                                    } => {
                                                        let blob_path = g
                                                            .da_pins_dir
                                                            .join(format!("{}.bin", hex::encode(blob_hash)));
                                                        let removed_bytes = std::fs::metadata(&blob_path)
                                                            .map(|m| m.len())
                                                            .unwrap_or(0);
                                                        if std::fs::remove_file(&blob_path).is_ok() {
                                                            g.da_stored_bytes = g
                                                                .da_stored_bytes
                                                                .saturating_sub(removed_bytes);
                                                        }
                                                        push_tape(
                                                            &mut g,
                                                            "da",
                                                            &hex::encode(&blob_hash[..6]),
                                                            "UM",
                                                            format!(
                                                                "Shielded ZODA DA Unpin {} ({} GC'd, {} uUM deposit refunded)",
                                                                hex::encode(&blob_hash[..6]),
                                                                bucket.label(),
                                                                bucket.deposit_uum()
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::EscrowRelease {
                                                        escrow_id,
                                                        party_a_payout,
                                                        party_b_payout,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "escrow",
                                                            &hex::encode(&escrow_id[..6]),
                                                            "PQ",
                                                            format!(
                                                                "Shielded EscrowRelease {} (0% P2P: A={}, B={})",
                                                                hex::encode(&escrow_id[..6]),
                                                                party_a_payout,
                                                                party_b_payout
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::EscrowZkSettle {
                                                        escrow_id,
                                                        party_a_payout,
                                                        party_b_payout,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "escrow",
                                                            &hex::encode(&escrow_id[..6]),
                                                            "zkVM",
                                                            format!(
                                                                "PolkaVM+Ligerito EscrowZkSettle {} (A={}, B={})",
                                                                hex::encode(&escrow_id[..6]),
                                                                party_a_payout,
                                                                party_b_payout
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::LoanOfferOpen {
                                                        offer_id,
                                                        amount,
                                                        apr_bps,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "lending",
                                                            &hex::encode(&offer_id[..6]),
                                                            "PQ",
                                                            format!(
                                                                "On-chain LoanOfferOpen {} ({} locked @ {:.2}% APR)",
                                                                hex::encode(&offer_id[..6]),
                                                                amount,
                                                                *apr_bps as f64 / 100.0
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::MarginPositionOpen {
                                                        position_id,
                                                        collateral_amount,
                                                        borrow_amount,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "margin",
                                                            &hex::encode(&position_id[..6]),
                                                            "PQ",
                                                            format!(
                                                                "On-chain MarginPositionOpen {} (col={}, borrow={})",
                                                                hex::encode(&position_id[..6]),
                                                                collateral_amount,
                                                                borrow_amount
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    ExternalValueFlow::SyndicateSubscribe {
                                                        token_id_hash,
                                                        quote_amount,
                                                        share_amount,
                                                        ..
                                                    } => {
                                                        push_tape(
                                                            &mut g,
                                                            "syndicate",
                                                            &hex::encode(&token_id_hash[..6]),
                                                            "PQ",
                                                            format!(
                                                                "On-chain SyndicateSubscribe {} (quote={}, shares={})",
                                                                hex::encode(&token_id_hash[..6]),
                                                                quote_amount,
                                                                share_amount
                                                            ),
                                                            None,
                                                        );
                                                    }
                                                    _ => {}
                                                }
                                            }
                                            included_pq_txs.push(pq_tx_bytes.clone());
                                            included_tx_blobs.push(pq_tx_bytes);
                                            executed_rollup_tx_hashes.push(pq_tx_key_for_evict);
                                            Ok((first_pos, out_count))
                                        }
                                        Err(e) => Err(e.to_string()),
                                    }
                                }
                                Err(_) => Err("pq bridge lock poisoned".to_string()),
                            }
                        }
                    };
                commit_ms += t_commit.elapsed().as_secs_f64() * 1000.0;
                let t_dex = Instant::now();
                // Open any single-proof PQ market-making LP positions directly on penumbra_sdk_dex!
                for (a1, a2, r1, r2, p, q, fee_bps, nonce) in dex_positions_to_open {
                    let pair = DirectedTradingPair::new(a1, a2);
                    let pos = Position::new_with_nonce(
                        nonce,
                        pair,
                        fee_bps,
                        Amount::from(p as u128),
                        Amount::from(q as u128),
                        Reserves {
                            r1: Amount::from(r1 as u128),
                            r2: Amount::from(r2 as u128),
                        },
                    );
                    let sdk_id = pos.id().0;
                    match app.seed_dex_position(pos).await {
                        Ok(()) => {
                            if let Ok(mut bg) = driver_bridge.lock() {
                                let pq_pid = penumbra_pq_pool::position_id_from_nonce(&nonce);
                                bg.pq_dex_positions.insert(nonce, sdk_id);
                                bg.pq_dex_positions.insert(pq_pid, sdk_id);
                                persist_pq_dex_positions(&bg);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(?e, "PQ LP position open warning");
                        }
                    }
                }
                for pq_pid in dex_positions_to_close {
                    let maybe_sdk_id = driver_bridge
                        .lock()
                        .ok()
                        .and_then(|mut bg| {
                            let removed = bg.pq_dex_positions.remove(&pq_pid);
                            if removed.is_some() {
                                persist_pq_dex_positions(&bg);
                            }
                            removed
                        });
                    if let Some(sdk_id) = maybe_sdk_id {
                        match app
                            .close_dex_position(&penumbra_sdk_dex::lp::position::Id(sdk_id))
                            .await
                        {
                            Ok(Some((a1, r1, a2, r2))) => {
                                if let (Some(d1), Some(d2)) =
                                    (map_sdk_id_to_pq_denom(&a1), map_sdk_id_to_pq_denom(&a2))
                                {
                                    let pq_a1 = asset_id_from_denom(d1);
                                    let pq_a2 = asset_id_from_denom(d2);
                                    let r1_u64 = u64::try_from(r1).unwrap_or(u64::MAX);
                                    let r2_u64 = u64::try_from(r2).unwrap_or(u64::MAX);
                                    if let Ok(mut bg) = driver_bridge.lock() {
                                        bg.closed_dex_reserves.insert(
                                            hex::encode(pq_pid),
                                            (pq_a1, r1_u64, pq_a2, r2_u64),
                                        );
                                        persist_closed_dex_reserves(&bg);
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                tracing::warn!(?e, "PQ LP position close warning");
                            }
                        }
                    }
                }
                // Route any verified PQ swaps directly through Penumbra's real DEX batch auction!
                let cur_tx_idx = pq_results.len();
                for (a1, a2, d1, d2) in dex_swaps_to_route {
                    let tp = TradingPair::new(a1, a2);
                    let (f1, f2) = if tp.asset_1() == a1 {
                        (Amount::from(d1 as u128), Amount::from(d2 as u128))
                    } else {
                        (Amount::from(d2 as u128), Amount::from(d1 as u128))
                    };
                    match app.execute_pq_dex_swap(tp, f1, f2).await {
                        Ok(()) => {
                            if let Some(recipient_addr) = pq_swap_recipient {
                                pending_pq_swap_settlements.push((
                                    cur_tx_idx,
                                    tp,
                                    f1,
                                    f2,
                                    recipient_addr,
                                ));
                            }
                        }
                        Err(e) => {
                            tracing::warn!(?e, "PQ swap DEX routing warning");
                        }
                    }
                }
                dex_ms += t_dex.elapsed().as_secs_f64() * 1000.0;
                // Commit any PQ IBC v1 outbound packet commitments straight into Cnidarium JMT
                // and emit real `send_packet` ABCI events so Hermes picks them up natively!
                for (ch, seq, commit_hash, ics20_json, rev, th, ts, denom_str, amt) in
                    ibc_packets_to_commit
                {
                    match app
                        .commit_pq_ibc_v1_packet(
                            &ch,
                            seq,
                            commit_hash,
                            &ics20_json,
                            rev,
                            th,
                            ts,
                            &denom_str,
                            amt,
                        )
                        .await
                    {
                        Ok((_assigned_seq, send_ev)) => {
                            block_ibc_events.push(send_ev);
                        }
                        Err(e) => {
                            tracing::warn!(?e, channel = %ch, sequence = seq, "PQ IBCv1 Cnidarium commit warning");
                        }
                    }
                }
                if apply_res.is_err() {
                    rejected_pq_keys.push(pq_tx_key_for_evict);
                }
                pq_results.push((pq_reply, apply_res));
            }
            let t_tree_flush = Instant::now();
            if batch_any_committed || encrypted_notes_dirty {
                if batch_any_committed {
                    if let Ok(mut g) = driver_bridge.lock() {
                        if g.pool.state_tree.len() > batch_tree_start {
                            g.pool.flush_deferred_state_tree(batch_tree_start);
                        }
                    }
                }
                if let Ok(_write_guard) = encrypted_notes_write_lock.lock() {
                    let notes_to_write = driver_bridge.lock().ok().and_then(|mut g| {
                        if encrypted_notes_dirty || g.encrypted_notes_dirty {
                            match serde_json::to_vec(&g.encrypted_notes) {
                                Ok(bytes) => {
                                    g.encrypted_notes_dirty = false;
                                    Some(bytes)
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "failed to serialize encrypted_notes; keeping dirty flag");
                                    None
                                }
                            }
                        } else {
                            None
                        }
                    });
                    if let Some(json) = notes_to_write {
                        if let Err(e) = atomic_write_fsync(&encrypted_notes_path, &json) {
                            if let Ok(mut g) = driver_bridge.lock() {
                                g.encrypted_notes_dirty = true;
                            }
                            tracing::warn!(error = %e, "failed to persist encrypted_notes; dirty flag restored");
                        }
                    }
                }
            }
            let tree_flush_ms = if batch_any_committed {
                t_tree_flush.elapsed().as_secs_f64() * 1000.0
            } else {
                0.0
            };
            if n_pq_batch > 0 {
                tracing::info!(
                    height = next_height,
                    txs = n_pq_batch,
                    verify_par_ms,
                    commit_ms,
                    tree_flush_ms,
                    dex_ms,
                    "PQ batch block breakdown"
                );
            }

            // 2b. Execute any queued Hermes PQ-direct `IbcRelay` batches against real Penumbra IBC!
            let mut relayed_tx_records: Vec<(String, Vec<tendermint::abci::Event>)> = Vec::new();
            let mut ibc_relay_results: Vec<(
                oneshot::Sender<Result<(u64, String, Vec<tendermint::abci::Event>), String>>,
                Result<(u64, String, Vec<tendermint::abci::Event>), String>,
            )> = Vec::with_capacity(ibc_relay_batch.len());
            for (idx, item) in ibc_relay_batch.into_iter().enumerate() {
                match app.deliver_pq_ibc_relay(item.raw_actions).await {
                    Ok(events) => {
                        let tx_hash = hex::encode(blake3_hash(
                            b"penumbra2-pq-ibc-relay-txhash",
                            format!("{next_height}:{idx}:{}", events.len()).as_bytes(),
                        ))
                        .to_uppercase();
                        block_ibc_events.extend(events.clone());
                        relayed_tx_records.push((tx_hash.clone(), events.clone()));
                        ibc_relay_results.push((item.reply, Ok((next_height, tx_hash, events))));
                    }
                    Err(e) => {
                        ibc_relay_results.push((item.reply, Err(e.to_string())));
                    }
                }
            }

            // 2c. Drain inbound ICS-20 PQ mints/refunds queued by `transfer.rs` (`pq_pool/ibc_v1_mints/*`)
            // and directly insert the shielded PQ notes into `PqShieldedPool.state_tree`!
            let mut drained_ibc_mints = 0usize;
            let mut migration_mints_dirty = false;
            let mut requeue: Vec<serde_json::Value> = Vec::new();
            if let Ok(queued_mints) = app.drain_pq_ibc_v1_mints().await {
                if !queued_mints.is_empty() {
                    if let Ok(mut bg) = driver_bridge.lock() {
                        for q in queued_mints {
                            let ch = q.get("channel_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let seq = q.get("packet_seq").and_then(|v| v.as_u64()).unwrap_or(0);
                            let denom = q.get("denom").and_then(|v| v.as_str()).unwrap_or("");
                            let amt = q
                                .get("amount")
                                .and_then(|v| v.as_str())
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            let recv = q.get("receiver").and_then(|v| v.as_str()).unwrap_or("");
                            let is_refund = q.get("is_refund").and_then(|v| v.as_bool()).unwrap_or(false);
                            let is_migration = ch == penumbra_pq_pool::pool::PQ_MIGRATION_CHANNEL;
                            let minted = amt > 0
                                && match penumbra_pq_pool::PqAddress::from_penumbra2_string(recv) {
                                    Some(pq_addr) => {
                                        let note = penumbra_pq_pool::pool::ibc_mint_note(
                                            &ch, seq, is_refund, denom, amt, pq_addr,
                                        );
                                        match bg.pool.consensus_mint_ibc_note(&ch, seq, note.commitment(), is_refund) {
                                            Ok(position) => {
                                                if is_migration {
                                                    bg.migration_mints.insert(
                                                        0,
                                                        MigrationMintDto {
                                                            channel: ch.clone(),
                                                            seq,
                                                            denom: denom.to_string(),
                                                            amount: amt.to_string(),
                                                            receiver: recv.to_string(),
                                                            position,
                                                            height: next_height,
                                                        },
                                                    );
                                                    migration_mints_dirty = true;
                                                }
                                                true
                                            }
                                            Err(_) => false,
                                        }
                                    }
                                    None => false,
                                };
                            if minted {
                                drained_ibc_mints += 1;
                            } else if is_migration {
                                // v1 value is already burned: never drop a migration mint
                                tracing::error!(channel = %ch, seq, "penumbra-1 migration mint failed; requeued");
                                requeue.push(q);
                            }
                        }
                    }
                }
            }
            if migration_mints_dirty {
                if let Ok(bg) = driver_bridge.lock() {
                    // lookup index for wallets (seq, position); not consensus state
                    if let Ok(bytes) = serde_json::to_vec(&bg.migration_mints) {
                        persist_pq_pool_fsync(&migration_mints_path, &bytes);
                    }
                }
            }
            for q in &requeue {
                if let Err(e) = app.requeue_pq_ibc_v1_mint(q) {
                    tracing::error!(?e, "failed to requeue penumbra-1 migration mint");
                }
            }

            // 3. EndBlock (runs real DEX batch auction clearing + compact block construction!)
            //    + Roll Tachyon epoch BEFORE committing so `pq_pool/state_root`, `pq_pool/epoch`,
            //      `pq_pool/snapshot`, and `pq_pool/compute_snapshot` land in the EXACT SAME
            //      Cnidarium RocksDB WriteBatch as `Header.app_hash`!
            let t_end_block = Instant::now();
            let end_events = app
                .end_block(&request::EndBlock {
                    height: next_height as i64,
                })
                .await;
            let end_block_ms = t_end_block.elapsed().as_secs_f64() * 1000.0;
            block_ibc_events.extend(end_events);
            // Settle batch-cleared DEX swap outputs directly into shielded PQ notes for callers
            // that supplied `swap_recipient_pq_addr`!
            let mut pq_swap_outputs: Vec<Vec<PqMintedNoteDto>> =
                vec![Vec::new(); pq_results.len()];
            let mut settled_swap_notes = 0usize;
            if !pending_pq_swap_settlements.is_empty() {
                for (tx_idx, tp, f1, f2, recipient_addr) in pending_pq_swap_settlements {
                    match app.get_batch_swap_output_data(next_height, tp).await {
                        Ok(Some(bsod)) => {
                            let (out_1, out_2) = bsod.pro_rata_outputs((f1, f2));
                            if let Ok(mut bg) = driver_bridge.lock() {
                                for (sdk_id, amt_u128) in [
                                    (tp.asset_1(), out_1.value()),
                                    (tp.asset_2(), out_2.value()),
                                ] {
                                    if amt_u128 == 0 {
                                        continue;
                                    }
                                    let Some(denom) = map_sdk_id_to_pq_denom(&sdk_id) else {
                                        tracing::warn!(
                                            height = next_height,
                                            "skipping unmapped PQ swap output asset"
                                        );
                                        continue;
                                    };
                                    let amt = amt_u128.min(u64::MAX as u128) as u64;
                                    // Deterministic rseed derived from consensus inputs (never OsRng!).
                                    let rseed = blake3_hash(
                                        b"penumbra2-swap-out-rseed",
                                        format!("{next_height}:{tx_idx}:{denom}:{amt}").as_bytes(),
                                    );
                                    let note = penumbra_pq_pool::PqNote::new(
                                        asset_id_from_denom(denom),
                                        amt,
                                        recipient_addr,
                                        rseed,
                                    );
                                    match bg.pool.insert_bridge_note_commitment(note.commitment()) {
                                        Ok(position) => {
                                            if let Ok(note_bytes) = postcard::to_allocvec(&note) {
                                                if let Some(slot) = pq_swap_outputs.get_mut(tx_idx) {
                                                    slot.push(PqMintedNoteDto {
                                                        denom: denom.to_string(),
                                                        amount: amt,
                                                        position,
                                                        note_hex: hex::encode(note_bytes),
                                                    });
                                                }
                                                settled_swap_notes += 1;
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!(
                                                ?e,
                                                denom,
                                                amt,
                                                "PQ swap output note insert failed"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            tracing::warn!(
                                height = next_height,
                                "no BatchSwapOutputData found for PQ swap settlement"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                ?e,
                                height = next_height,
                                "failed to read BatchSwapOutputData for PQ swap settlement"
                            );
                        }
                    }
                }
                if settled_swap_notes > 0 {
                    if let Ok(bg) = driver_bridge.lock() {
                        if let Ok(bytes) = postcard::to_allocvec(&bg.pool) {
                            persist_pq_pool_fsync(&bg.pq_state_path, &bytes);
                        }
                    }
                }
            }
            // Capture dynamic on-chain Penumbra staking validator updates BEFORE app.commit()
            // resets the inter-block StateDelta!
            let staking_val_updates = app.cometbft_validator_updates();
            let t_snapshot = Instant::now();
            let mut pq_state_snapshot: Option<Vec<u8>> = None;
            let mut compute_snapshot: Option<Vec<u8>> = None;
            let mut da_pins_snapshot: Option<Vec<u8>> = None;
            let mut gov_registry_snapshot: Option<Vec<u8>> = None;
            if let Ok(mut bg) = driver_bridge.lock() {
                bg.pool.set_block_height(next_height);
                let mut epoch_rolled = false;
                let pq_epoch_blocks = effective_pq_epoch_blocks();
                if next_height % pq_epoch_blocks == 0 {
                    bg.pool.advance_epoch();
                    epoch_rolled = true;
                }
                let pq_root = bg.pool.state_commitment();
                let mut pending_pq_root: Option<Hash32> = None;
                let pq_mutated = !pq_results.is_empty()
                    || drained_ibc_mints > 0
                    || settled_swap_notes > 0
                    || epoch_rolled
                    || last_committed_pq_root != Some(pq_root);
                if pq_mutated || next_height == 1 {
                    match postcard::to_allocvec(&bg.pool) {
                        Ok(b) => {
                            pq_state_snapshot = Some(b);
                            pending_pq_root = Some(pq_root);
                        }
                        Err(e) => {
                            tracing::error!(height = next_height, error = ?e, "failed to serialize pq_pool snapshot; keeping previous committed root marker");
                        }
                    }
                    compute_snapshot = postcard::to_allocvec(&bg.pool.compute).ok();
                    da_pins_snapshot = postcard::to_allocvec(&bg.pool.da_pins).ok();
                    if bg.pool.gov_registry.commitment().is_some() {
                        gov_registry_snapshot = postcard::to_allocvec(&bg.pool.gov_registry).ok();
                    }
                }
                let mut syndicate_rollups_snapshot: Option<Vec<u8>> = None;
                let mut pending_rollups_root: Option<Hash32> = None;
                let rollups_root = bg.syndicate_rollups.commitment();
                if last_committed_rollups_root != Some(rollups_root) || next_height == 1 {
                    match serde_json::to_vec(&bg.syndicate_rollups) {
                        Ok(b) => {
                            syndicate_rollups_snapshot = Some(b);
                            pending_rollups_root = Some(rollups_root);
                        }
                        Err(e) => {
                            tracing::error!(height = next_height, error = %e, "failed to serialize syndicate_rollups snapshot; keeping previous committed root marker");
                        }
                    }
                }
                let pq_notes = bg.pool.state_tree.len();
                let pq_ep = bg.pool.nullifiers.current_epoch;
                match app.commit_pq_pool_state_root(
                    pq_root,
                    pq_notes,
                    pq_ep,
                    pq_state_snapshot.clone(),
                    compute_snapshot.clone(),
                    da_pins_snapshot,
                    gov_registry_snapshot,
                    Some(rollups_root),
                    syndicate_rollups_snapshot,
                ) {
                    Ok(()) => {
                        if let Some(r) = pending_pq_root {
                            last_committed_pq_root = Some(r);
                        }
                        if let Some(r) = pending_rollups_root {
                            last_committed_rollups_root = Some(r);
                        }
                    }
                    Err(e) => {
                        tracing::warn!(?e, "failed to commit pq_pool state into Cnidarium JMT");
                    }
                }
            }
            // Persist pre-JMT QMDB WAL BEFORE `app.commit()` so a crash between Cnidarium commit
            // and `evm_qmdb.commit_batch()` is deterministically reconciled on startup.
            let pending_qmdb_wal_path = driver_bridge
                .lock()
                .ok()
                .and_then(|bg| bg.evm_withdrawals_path.parent().map(|p| p.join("pending_qmdb_batch.postcard")));
            if let Some(ref wal_path) = pending_qmdb_wal_path {
                let mut pre_hashes = executed_rollup_tx_hashes.clone();
                pre_hashes.sort();
                pre_hashes.dedup();
                let exec_key_pre = format!("consensus/rollup_exec/{next_height:012}").into_bytes();
                let exec_val_pre = postcard::to_allocvec(&pre_hashes).unwrap_or_default();
                let wal_ops = driver_bridge.lock().ok().map(|bg| {
                    let (mut ops, _, _) = collect_consensus_ibcv2_packet_ops(&bg, next_height);
                    ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                        key: b"consensus/syndicate_rollups_root".to_vec(),
                        value: bg.syndicate_rollups.commitment().to_vec(),
                    });
                    ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                        key: exec_key_pre,
                        value: exec_val_pre,
                    });
                    if let Some((_, _, _, _, _, _, _, _, _, _, ref next_ep_ids, _)) = p2p_finalized {
                        if let Some((next_ep, ref next_ids)) = next_ep_ids {
                            let next_vals: Vec<penumbra_pq_bridge_verifier::ValidatorEntry> = next_ids
                                .iter()
                                .map(|id| penumbra_pq_bridge_verifier::ValidatorEntry {
                                    validator_id: id.validator_id,
                                    base_view: id.registration.base_view,
                                    upper_depth: id.registration.upper_depth,
                                    epoch_root: id.epoch_root,
                                    voting_power: id.voting_power,
                                })
                                .collect();
                            if let Ok(v) = postcard::to_allocvec(&next_vals) {
                                ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                                    key: format!("consensus/epochs/{next_ep}").into_bytes(),
                                    value: v,
                                });
                            }
                        }
                    } else if (view + 1) % 512 == 0 {
                        let next_ep = (view + 1) / 512;
                        let next_vals = crate::bridge_proofs::next_devnet_epoch_validators(
                            next_ep,
                            simplex_nodes.len(),
                            view + 1,
                            4,
                        );
                        if let Ok(v) = postcard::to_allocvec(&next_vals) {
                            ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                                key: format!("consensus/epochs/{next_ep}").into_bytes(),
                                value: v,
                            });
                        }
                    }
                    ops
                });
                if let Some(ops) = wal_ops {
                    if let Ok(wal_bytes) = postcard::to_allocvec(&PendingQmdbBatch {
                        height: next_height,
                        ops,
                    }) {
                        if let Err(e) = atomic_write_fsync(wal_path, &wal_bytes) {
                            tracing::error!(height = next_height, error = %e, "FATAL: failed to persist pending_qmdb_batch WAL before app.commit");
                            panic!("fatal: failed to persist pending_qmdb_batch WAL at height {next_height}: {e}");
                        }
                    }
                }
            }
            let snapshot_ms = t_snapshot.elapsed().as_secs_f64() * 1000.0;
            let t_jmt_commit = Instant::now();
            let jmt_root = app.commit(driver_storage.clone()).await;
            let jmt_commit_ms = t_jmt_commit.elapsed().as_secs_f64() * 1000.0;
            last_app_hash = jmt_root.0;
            current_height = next_height;

            // Roll up any SwapExecutions produced by this committed block (O(swaps in block)).
            // Idle blocks only bump `last_indexed_height` in RAM with zero disk I/O.
            {
                let block_prefix = format!("dex/swap_execution/{next_height:020}/");
                let post_snap = driver_storage.latest_snapshot();
                let new_execs = scan_dex_executions_prefix(
                    &post_snap,
                    &block_prefix,
                    next_height,
                    slot_ms,
                    Some(slot_time_ms),
                    0,
                )
                .await;
                let liq_snapshot = if let Ok(mut bg) = driver_bridge.lock() {
                    let has_active_margin_work = bg.margin.positions.iter().any(|p| {
                        (p.status == "open" && p.active_challenge.is_some())
                            || p.status == "auction"
                    });
                    if !new_execs.is_empty() || has_active_margin_work {
                        let onchain_liqs =
                            sync_spot_execs_to_margin_and_perps(&mut bg, &new_execs, next_height);
                        if onchain_liqs > 0 {
                            postcard::to_allocvec(&bg.pool)
                                .ok()
                                .map(|b| (bg.pq_state_path.clone(), b))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((pq_path, bytes)) = liq_snapshot {
                    persist_pq_pool_fsync(&pq_path, &bytes);
                }
                let archive_snapshot = if let Ok(mut g) = driver_dex_candles.write() {
                    if !new_execs.is_empty() {
                        let added = g.ingest_batch(new_execs, next_height);
                        if added > 0 {
                            g.to_archive_bytes().ok()
                        } else {
                            None
                        }
                    } else {
                        g.last_indexed_height = g.last_indexed_height.max(next_height);
                        None
                    }
                } else {
                    None
                };
                if let Some(bytes) = archive_snapshot {
                    let save_path = driver_dex_candles_path.clone();
                    tokio::task::spawn_blocking(move || {
                        if let Err(e) = crate::dex_candles::write_atomic_bytes(&save_path, &bytes) {
                            tracing::warn!(error = %e, "failed to persist dex_candles archive");
                        }
                    });
                }
            }

            // Check Penumbra governance UpgradePlan halt bit + version state after every block!
            let (post_app_version, post_chain_halted, post_next_upgrade_height) = {
                use penumbra_sdk_governance::StateReadExt as _;
                let post_snap = driver_storage.latest_snapshot();
                let v = crate::migrate::simplex_upgrade::read_app_version(&post_snap).await;
                let halted = post_snap.is_chain_halted().await;
                let next_up =
                    crate::migrate::simplex_upgrade::read_next_upgrade_height(&post_snap).await;
                (v, halted, next_up)
            };
            if let Ok(mut bg) = driver_bridge.lock() {
                bg.app_version = post_app_version;
                bg.chain_halted = post_chain_halted;
                bg.next_upgrade_height = post_next_upgrade_height;
                if !staking_val_updates.is_empty() {
                    let (_applied, power_deltas) =
                        bg.tm_bridge.apply_validator_updates(&staking_val_updates);
                    if !power_deltas.is_empty() {
                        for &(v_idx, new_p) in &power_deltas {
                            if let Some(vault) = bg.proxy_registry.vaults.get_mut(&v_idx) {
                                vault.voting_power = new_p;
                            }
                        }
                        if let Some((ref p2p_handle, _)) = replicated_driver {
                            let peers = p2p_handle.peers();
                            let pks = p2p_handle.bonsai_pks();
                            let mut current_vps = p2p_handle.voting_powers();
                            for &(v_idx, new_p) in &power_deltas {
                                if v_idx < current_vps.len() {
                                    current_vps[v_idx] = new_p;
                                }
                            }
                            let specs: Vec<penumbra_consensus_simplex::EpochValidatorSpec> = peers
                                .iter()
                                .enumerate()
                                .filter_map(|(i, addr)| {
                                    let pk = *pks.get(i)?;
                                    let vp = current_vps.get(i).copied().unwrap_or(0);
                                    if vp == 0 {
                                        return None;
                                    }
                                    Some(penumbra_consensus_simplex::EpochValidatorSpec {
                                        index: i,
                                        p2p_addr: *addr,
                                        bonsai_pk: pk,
                                        voting_power: vp,
                                    })
                                })
                                .collect();
                            if !specs.is_empty() {
                                let sched = penumbra_consensus_simplex::EpochValidatorSetSchedule {
                                    active_epoch: p2p_handle.current_epoch().saturating_add(1),
                                    active_validator_limit: penumbra_consensus_simplex::DEFAULT_ACTIVE_VALIDATOR_LIMIT,
                                    validators: specs,
                                };
                                if let Err(e) = p2p_handle.schedule_epoch_validator_set(sched) {
                                    tracing::warn!(error = %e, "failed to schedule epoch-boundary validator set update");
                                }
                            }
                            p2p_handle.update_voting_powers(power_deltas);
                        }
                    }
                }
            }

            // 4. Finality certificate: in replicated multi-process P2P mode, consensus + ZODA DA
            //    was ALREADY finalized by >= 2f+1 remote validators; ACK the new JMT root back!
            let t_zoda_bft = Instant::now();
            let (
                final_zoda_root,
                notarize_bytes,
                finalize_bytes,
                block_nullified_slots,
                block_faults,
                local_encoded_da,
                local_archived_block,
                local_active_entries,
                local_rotation_proof,
            ) = if let Some((
                p2p_header_digest,
                p2p_zoda_root,
                p2p_notarize_bytes,
                p2p_finalize_bytes,
                p2p_nullified,
                p2p_faults,
                p2p_header,
                p2p_notarize_votes,
                p2p_finalize_votes,
                p2p_active_identities,
                p2p_next_epoch_identities,
                commit_ack,
            )) = p2p_finalized
            {
                use base64::Engine as _;
                let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
                let mut archived_dto = crate::simplex_join::ArchivedBlockDto {
                    header: p2p_header.clone(),
                    slot_time_ms,
                    da_mode: "replicated_p2p".to_string(),
                    v1_txs_b64: included_v1_txs.iter().map(|t| enc(t)).collect(),
                    pq_txs_b64: included_pq_txs.iter().map(|t| enc(t)).collect(),
                    notarize_votes_b64: p2p_notarize_votes
                        .iter()
                        .map(|(i, v)| (*i, enc(v)))
                        .collect(),
                    finalize_votes_b64: p2p_finalize_votes
                        .iter()
                        .map(|(i, v)| (*i, enc(v)))
                        .collect(),
                    post_app_hash_hex: hex::encode(last_app_hash),
                    executed_rollup_tx_hashes: None,
                    executed_rollup_tx_proof: None,
                };
                executed_rollup_tx_hashes.sort();
                executed_rollup_tx_hashes.dedup();
                let exec_key = format!("consensus/rollup_exec/{current_height:012}").into_bytes();
                let exec_val = postcard::to_allocvec(&executed_rollup_tx_hashes).unwrap_or_default();
                let commit_res = if let Ok(mut bg) = driver_bridge.lock() {
                    let (mut batch_ops, new_next_seq, pending_ibcv2) =
                        collect_consensus_ibcv2_packet_ops(&bg, current_height);
                    let vr_root = bg.syndicate_rollups.commitment().to_vec();
                    batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                        key: b"consensus/jmt_app_hash".to_vec(),
                        value: last_app_hash.to_vec(),
                    });
                    batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                        key: b"consensus/syndicate_rollups_root".to_vec(),
                        value: vr_root,
                    });
                    batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                        key: exec_key.clone(),
                        value: exec_val.clone(),
                    });
                    let rot_kv = p2p_next_epoch_identities.as_ref().and_then(|(next_ep, next_ids)| {
                        let next_vals: Vec<penumbra_pq_bridge_verifier::ValidatorEntry> = next_ids
                            .iter()
                            .map(|id| penumbra_pq_bridge_verifier::ValidatorEntry {
                                validator_id: id.validator_id,
                                base_view: id.registration.base_view,
                                upper_depth: id.registration.upper_depth,
                                epoch_root: id.epoch_root,
                                voting_power: id.voting_power,
                            })
                            .collect();
                        postcard::to_allocvec(&next_vals).ok().map(|v| {
                            let k = format!("consensus/epochs/{next_ep}").into_bytes();
                            (*next_ep, k, v)
                        })
                    });
                    if let Some((_, ref k, ref v)) = rot_kv {
                        batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                            key: k.clone(),
                            value: v.clone(),
                        });
                    }
                    match bg.evm_qmdb.commit_batch(&batch_ops) {
                        Ok(root) => {
                            if let Some(ref wp) = pending_qmdb_wal_path {
                                let _ = std::fs::remove_file(wp);
                            }
                            apply_committed_consensus_ibcv2_packets(&mut bg, root, new_next_seq, pending_ibcv2);
                            if let Some(ep) = bg.evm_qmdb.prove_inclusion(&exec_key) {
                                archived_dto.executed_rollup_tx_hashes = Some(executed_rollup_tx_hashes.clone());
                                archived_dto.executed_rollup_tx_proof = Some(ep.clone());
                                if block_had_rollup_tx {
                                    bg.rollup_exec_proofs.insert(current_height, (executed_rollup_tx_hashes.clone(), ep));
                                    while bg.rollup_exec_proofs.len() > 65_536 {
                                        if let Some(&oldest) = bg.rollup_exec_proofs.keys().next() {
                                            bg.rollup_exec_proofs.remove(&oldest);
                                        } else {
                                            break;
                                        }
                                    }
                                    bg.rollup_exec_proofs_dirty = true;
                                }
                            }
                            Ok((root, rot_kv))
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    Err(penumbra_consensus_simplex::QmdbError::Io(
                        std::io::Error::new(std::io::ErrorKind::Other, "driver_bridge lock poisoned"),
                    ))
                };
                if block_had_rollup_tx {
                    flush_rollup_exec_proofs_off_lock(&driver_bridge);
                }
                let (qmdb_app_root, pending_rot_kv) = match commit_res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::error!(height = current_height, error = %e, "FATAL: evm_qmdb commit_batch failed; exiting for clean crash recovery");
                        panic!("fatal: evm_qmdb commit_batch failed at height {current_height}: {e}");
                    }
                };
                // If block H-1 committed an epoch-rotation KV into evm_qmdb, its root is NOW
                // anchored in this block H's `p2p_header.app_state_root`. Build & verify the proof!
                let rot_proof_out = if let Some((next_ep, k, v, hp)) =
                    pending_replicated_rot_proof.take()
                {
                    let pre_vals: Vec<penumbra_pq_bridge_verifier::ValidatorEntry> =
                        p2p_active_identities
                            .iter()
                            .map(|id| penumbra_pq_bridge_verifier::ValidatorEntry {
                                validator_id: id.validator_id,
                                base_view: id.registration.base_view,
                                upper_depth: id.registration.upper_depth,
                                epoch_root: id.epoch_root,
                                voting_power: id.voting_power,
                            })
                            .collect();
                    crate::bridge_proofs::build_and_verify_bridge_packet_proof(
                        &archived_dto,
                        &hp,
                        k,
                        v,
                        &pre_vals,
                    )
                    .ok()
                    .map(|(b, _)| (next_ep, b))
                } else {
                    None
                };
                // If this block H introduces an epoch rotation, stash its inclusion proof so
                // block H+1 (whose `app_state_root` commits block H's QMDB root) builds the proof.
                if let Some((next_ep, k, v)) = pending_rot_kv {
                    if let Some(hp) = driver_bridge
                        .lock()
                        .ok()
                        .and_then(|bg| bg.evm_qmdb.prove_inclusion(&k))
                    {
                        pending_replicated_rot_proof = Some((next_ep, k, v, hp));
                    }
                }
                let active_entries = build_validator_public_entries(&p2p_active_identities, &[], &[]);
                last_header_digest = p2p_header_digest;
                let _ = commit_ack.send(qmdb_app_root);
                if !rejected_v1_keys.is_empty() || !rejected_pq_keys.is_empty() {
                    if let Some((ref h, _)) = replicated_driver {
                        h.evict_rejected_txs(
                            std::mem::take(&mut rejected_v1_keys),
                            std::mem::take(&mut rejected_pq_keys),
                        );
                    }
                }
                (
                    p2p_zoda_root,
                    p2p_notarize_bytes,
                    p2p_finalize_bytes,
                    p2p_nullified,
                    p2p_faults,
                    None,
                    Some(archived_dto),
                    Some(active_entries),
                    rot_proof_out,
                )
            } else {
                    let da_payload = postcard::to_allocvec(&included_tx_blobs).unwrap_or_default();
                    let encoded_da = match encode_block_da(&da_payload, zoda_cfg) {
                        Ok(da) => da,
                        Err(e) => {
                            tracing::error!(?e, "ZODA DA encode failed");
                            continue;
                        }
                    };
                    // Commit evm_qmdb (outbound bridge packets + JMT anchor + next epoch validator
                    // set on 512-view boundaries) directly into SimplexBlockHeader.app_state_root so
                    // PolkaVM / Stylus contracts verify > 2/3 PQ finality with zero hot EOA.
                    let pending_epoch_rot: Option<(u64, Vec<u8>, Vec<u8>)> =
                        if (view + 1) % 512 == 0 {
                            let next_epoch = (view + 1) / 512;
                            let next_vals = crate::bridge_proofs::next_devnet_epoch_validators(
                                next_epoch,
                                simplex_nodes.len(),
                                view + 1,
                                4,
                            );
                            postcard::to_allocvec(&next_vals).ok().map(|val_bytes| {
                                let key_bytes = format!("consensus/epochs/{next_epoch}").into_bytes();
                                (next_epoch, key_bytes, val_bytes)
                            })
                        } else {
                            None
                        };
                    executed_rollup_tx_hashes.sort();
                    executed_rollup_tx_hashes.dedup();
                    let exec_key = format!("consensus/rollup_exec/{current_height:012}").into_bytes();
                    let exec_val = postcard::to_allocvec(&executed_rollup_tx_hashes).unwrap_or_default();
                    let (qmdb_app_root, exec_proof_opt) = match driver_bridge.lock() {
                        Ok(mut bg) => {
                            let (mut batch_ops, new_next_seq, pending_ibcv2) =
                                collect_consensus_ibcv2_packet_ops(&bg, current_height);
                            let vr_root = bg.syndicate_rollups.commitment().to_vec();
                            batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                                key: b"consensus/jmt_app_hash".to_vec(),
                                value: last_app_hash.to_vec(),
                            });
                            batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                                key: b"consensus/syndicate_rollups_root".to_vec(),
                                value: vr_root,
                            });
                            batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                                key: exec_key.clone(),
                                value: exec_val.clone(),
                            });
                            if let Some((_, ref k, ref v)) = pending_epoch_rot {
                                batch_ops.push(penumbra_consensus_simplex::QmdbOp::Put {
                                    key: k.clone(),
                                    value: v.clone(),
                                });
                            }
                            match bg.evm_qmdb.commit_batch(&batch_ops) {
                                Ok(root) => {
                                    if let Some(ref wp) = pending_qmdb_wal_path {
                                        let _ = std::fs::remove_file(wp);
                                    }
                                    apply_committed_consensus_ibcv2_packets(&mut bg, root, new_next_seq, pending_ibcv2);
                                    let ep = bg.evm_qmdb.prove_inclusion(&exec_key);
                                    if block_had_rollup_tx {
                                        if let Some(ref p) = ep {
                                            bg.rollup_exec_proofs.insert(current_height, (executed_rollup_tx_hashes.clone(), p.clone()));
                                            while bg.rollup_exec_proofs.len() > 65_536 {
                                                if let Some(&oldest) = bg.rollup_exec_proofs.keys().next() {
                                                    bg.rollup_exec_proofs.remove(&oldest);
                                                } else {
                                                    break;
                                                }
                                            }
                                            bg.rollup_exec_proofs_dirty = true;
                                        }
                                    }
                                    (root, ep)
                                }
                                Err(e) => {
                                    tracing::error!(height = current_height, error = %e, "FATAL: evm_qmdb commit_batch failed in single-host block driver");
                                    panic!("fatal: evm_qmdb commit_batch failed at height {current_height}: {e}");
                                }
                            }
                        }
                        Err(_) => {
                            tracing::error!(height = current_height, "FATAL: driver_bridge lock poisoned before evm_qmdb commit");
                            panic!("fatal: driver_bridge lock poisoned at height {current_height}");
                        }
                    };
                    if block_had_rollup_tx {
                        flush_rollup_exec_proofs_off_lock(&driver_bridge);
                    }
                    let header = SimplexBlockHeader {
                        height: current_height,
                        view,
                        parent_hash: last_header_digest,
                        app_state_root: qmdb_app_root,
                        zoda_root: encoded_da.zoda_root,
                        da_payload_bytes: da_payload.len() as u64,
                        tx_count: included_tx_blobs.len() as u32,
                    };

                    // Capture pre-rotation signing identities for epoch-rotation proof verification.
                    let signing_identities_pre = identities.clone();

                    // Rotate EpochTree cleanly every 512 views (16 subtrees * 32 views) so devnet runs indefinitely!
                    let mut rotated_bpks: Option<Vec<[u8; 40]>> = None;
                    if view > 0 && view % 512 == 0 {
                        let epoch_idx = view / 512;
                        let mut bpks = Vec::with_capacity(simplex_nodes.len());
                        for (i, node) in simplex_nodes.iter_mut().enumerate() {
                            let seed = blake3_hash(
                                b"penumbra2-simplex-epoch-seed",
                                format!("{i}:{epoch_idx}").as_bytes(),
                            );
                            bpks.push(validator_bonsai_pk_from_seed(&seed));
                            *node = SimplexValidatorNode::new(i, seed, view, 4);
                        }
                        rotated_bpks = Some(bpks);
                    }

                    let mut notarizations = Vec::with_capacity(simplex_nodes.len());
                    let mut finalizations = Vec::with_capacity(simplex_nodes.len());
                    for (i, node) in simplex_nodes.iter_mut().enumerate() {
                        if let Ok(nvote) = node.verify_da_and_notarize(&header, &encoded_da.shards[i], zoda_cfg) {
                            notarizations.push((i, nvote));
                        }
                        let (fvote, _) = node.sign_finalize_fast(&header);
                        finalizations.push((i, fvote));
                        identities[i] = node.public_identity();
                    }
                    let cert = SimplexFinalityCert {
                        header: header.clone(),
                        notarizations,
                        finalizations,
                        notarize_verify_ms: 0.0,
                        finalize_verify_ms: 0.0,
                    };
                    if let Err(e) = verify_finality_cert(&cert, &identities) {
                        tracing::error!(?e, "PQ Simplex finality cert failed");
                        continue;
                    }
                    last_header_digest = header.digest();
                    let zroot = encoded_da.zoda_root;
                    let nb = cert.notarize_wire_bytes();
                    let fb = cert.finalize_wire_bytes();
                    use base64::Engine as _;
                    let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
                    let archived_dto = crate::simplex_join::ArchivedBlockDto {
                        header,
                        slot_time_ms,
                        da_mode: "single_host".to_string(),
                        v1_txs_b64: included_v1_txs.iter().map(|t| enc(t)).collect(),
                        pq_txs_b64: included_pq_txs.iter().map(|t| enc(t)).collect(),
                        notarize_votes_b64: cert
                            .notarizations
                            .iter()
                            .map(|(i, v)| (*i, enc(&v.to_bytes())))
                            .collect(),
                        finalize_votes_b64: cert
                            .finalizations
                            .iter()
                            .map(|(i, v)| (*i, enc(&v.to_bytes())))
                            .collect(),
                        post_app_hash_hex: hex::encode(last_app_hash),
                        executed_rollup_tx_hashes: exec_proof_opt
                            .as_ref()
                            .map(|_| executed_rollup_tx_hashes.clone()),
                        executed_rollup_tx_proof: exec_proof_opt,
                    };
                    let rot_proof_out: Option<(u64, Vec<u8>)> =
                        if let Some((next_epoch, k, v)) = pending_epoch_rot {
                            let host_p = driver_bridge
                                .lock()
                                .ok()
                                .and_then(|bg| bg.evm_qmdb.prove_inclusion(&k));
                            let pre_vals: Vec<penumbra_pq_bridge_verifier::ValidatorEntry> =
                                signing_identities_pre
                                    .iter()
                                    .map(|id| penumbra_pq_bridge_verifier::ValidatorEntry {
                                        validator_id: id.validator_id,
                                        base_view: id.registration.base_view,
                                        upper_depth: id.registration.upper_depth,
                                        epoch_root: id.epoch_root,
                                        voting_power: id.voting_power,
                                    })
                                    .collect();
                            host_p.and_then(|hp| {
                                crate::bridge_proofs::build_and_verify_bridge_packet_proof(
                                    &archived_dto,
                                    &hp,
                                    k,
                                    v,
                                    &pre_vals,
                                )
                                .ok()
                                .map(|(b, _)| (next_epoch, b))
                            })
                        } else {
                            None
                        };
                    let entries_update = rotated_bpks
                        .as_deref()
                        .map(|bpks| build_validator_public_entries(&identities, bpks, &[]));
                    (
                        zroot,
                        nb,
                        fb,
                        0u64,
                        Vec::new(),
                        Some(encoded_da),
                        Some(archived_dto),
                        entries_update,
                        rot_proof_out,
                    )
                };
            let zoda_bft_ms = t_zoda_bft.elapsed().as_secs_f64() * 1000.0;
            let block_ms = t0.elapsed().as_secs_f64() * 1000.0;
            if n_pq_batch > 0 {
                tracing::info!(
                    height = current_height,
                    txs = n_pq_batch,
                    verify_cache_hits,
                    verify_par_ms,
                    commit_ms,
                    tree_flush_ms,
                    dex_ms,
                    end_block_ms,
                    snapshot_ms,
                    jmt_commit_ms,
                    zoda_bft_ms,
                    block_ms,
                    "PQ block full timing"
                );
            }

            // Update TendermintProxy state for gRPC/Veil/Zafu
            if let Ok(mut pg) = driver_proxy.write() {
                for blob in &included_tx_blobs {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&Sha256::digest(blob));
                    pg.tx_index.insert(h, (current_height, blob.clone()));
                }
                pg.latest_height = current_height;
                pg.blocks.insert(
                    current_height,
                    BlockRecord {
                        height: current_height,
                        block_hash: last_header_digest,
                        app_hash: last_app_hash,
                        timestamp_ms: slot_time_ms,
                        txs: included_tx_blobs.clone(),
                    },
                );
                if pg.blocks.len() > 4096 {
                    let cutoff = current_height.saturating_sub(4096);
                    pg.blocks.retain(|&h, _| h > cutoff);
                    pg.tx_index.retain(|_, (h, _)| *h > cutoff);
                }
            }

            // Update PQ bridge metadata & 07-tendermint co-signing (epoch rollover + JMT snapshot
            // already committed atomically above before `app.commit`).
            let mut pq_epoch = 0u64;
            let prepared_tm = if let Ok(mut bg) = driver_bridge.lock() {
                pq_epoch = bg.pool.nullifiers.current_epoch;
                bg.height = current_height;
                bg.view = view;
                bg.nullified_slots = block_nullified_slots;
                bg.last_app_hash = last_app_hash;
                bg.last_header_digest = last_header_digest;
                bg.last_block_time_ms = slot_time_ms;
                bg.last_block_tx_count = included_tx_blobs.len();
                bg.last_zoda_root = final_zoda_root;
                bg.last_notarize_bytes = notarize_bytes;
                bg.last_finalize_bytes = finalize_bytes;
                bg.last_block_ms = block_ms;
                if let Some(entries) = local_active_entries {
                    bg.active_validator_entries = entries;
                }
                if let Some(dto) = local_archived_block {
                    record_archived_block_dto(&mut bg.archived_blocks, dto);
                }
                if let Some((next_epoch, proof_bytes)) = local_rotation_proof {
                    bg.epoch_rotation_proofs.insert(next_epoch, proof_bytes);
                }
                if replicated_driver.is_none() && observer_opts.is_none() {
                    persist_simplex_epoch_state(
                        &simplex_epoch_state_path,
                        view,
                        &bg.epoch_rotation_proofs,
                    );
                }
                for fault in block_faults {
                    let (fview, fvidx, fkind) = fault.dedup_key();
                    push_tape(
                        &mut bg,
                        "slash",
                        &format!("val-{fvidx}"),
                        "SIMP",
                        format!(
                            "Verified slashable consensus equivocation (kind={fkind}) at view {fview}"
                        ),
                        None,
                    );
                    bg.consensus_faults.push(fault);
                }
                let prepared_tm = bg.tm_bridge.prepare_finalized_block(
                    current_height,
                    slot_time_ms,
                    header_app_hash,
                );
                if !block_ibc_events.is_empty() {
                    bg.tm_bridge.record_block_events(current_height, block_ibc_events);
                }
                for (tx_hash, evs) in relayed_tx_records {
                    bg.tm_bridge.record_tx_events(tx_hash, current_height, evs);
                }
                if let Some(encoded_da) = local_encoded_da {
                    bg.da_blocks.push(encoded_da);
                    if bg.da_blocks.len() > 16 {
                        bg.da_blocks.remove(0);
                    }
                }
                if !rollup_blocks_finalized_this_l1.is_empty() {
                    let zr_hex = hex::encode(final_zoda_root);
                    for (rid, rheight) in rollup_blocks_finalized_this_l1.drain(..) {
                        if let Some(rec) = bg.syndicate_rollups.rollups.get_mut(&rid) {
                            if let Some(blk) = rec
                                .finalized_blocks
                                .iter_mut()
                                .rev()
                                .find(|b| b.rollup_height == rheight)
                            {
                                blk.zoda_root_hex = Some(zr_hex.clone());
                            }
                        }
                    }
                }
                prepared_tm
            } else {
                Err(anyhow!("pq_bridge mutex poisoned"))
            };
            // Sign 07-tendermint CanonicalVote OUTSIDE `driver_bridge.lock()` so remote KMS HTTP calls never block RPCs.
            match prepared_tm {
                Ok(prep) => {
                    match SimplexTendermintBridge::sign_prepared_block(&prep, &kms_http_client).await {
                        Ok(sigs) => {
                            if let Ok(mut bg) = driver_bridge.lock() {
                                if let Err(e) = bg.tm_bridge.commit_signed_block(prep, sigs, last_app_hash) {
                                    tracing::error!(?e, height = current_height, "07-tendermint header commit failed");
                                } else if let Err(e) = bg.tm_bridge.save_checkpoint(&tm_checkpoint_path) {
                                    tracing::warn!(?e, "failed to save simplex_ibc_checkpoint.json");
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(?e, height = current_height, "07-tendermint CanonicalVote signing failed; advancing deterministic header chain without storing SignedHeader");
                            if let Ok(mut bg) = driver_bridge.lock() {
                                bg.tm_bridge
                                    .advance_header_chain_without_commit(prep, last_app_hash);
                                if let Err(ce) = bg.tm_bridge.save_checkpoint(&tm_checkpoint_path) {
                                    tracing::warn!(?ce, "failed to save simplex_ibc_checkpoint.json");
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(?e, height = current_height, "07-tendermint header prepare failed");
                }
            }
            for (reply, res) in faucet_results {
                let _ = reply.send(res);
            }
            for (reply, res) in dex_mm_close_results {
                let _ = reply.send(res);
            }
            for (reply, res) in ibc_relay_results {
                let _ = reply.send(res);
            }

            for (tx_idx, (reply, res)) in pq_results.into_iter().enumerate() {
                let Some(reply) = reply else { continue };
                let resp = match res {
                    Ok((first_output_pos, output_count)) => PqSubmitTxResponse {
                        ok: true,
                        height: current_height,
                        view,
                        epoch: pq_epoch,
                        first_output_pos,
                        output_count,
                        block_ms,
                        zoda_root: hex::encode(final_zoda_root),
                        notarize_bytes,
                        finalize_bytes,
                        error: None,
                        swap_output_notes: pq_swap_outputs
                            .get_mut(tx_idx)
                            .map(std::mem::take)
                            .unwrap_or_default(),
                    },
                    Err(e) => PqSubmitTxResponse {
                        ok: false,
                        height: current_height,
                        view,
                        epoch: pq_epoch,
                        first_output_pos: 0,
                        output_count: 0,
                        block_ms,
                        zoda_root: String::new(),
                        notarize_bytes: 0,
                        finalize_bytes: 0,
                        error: Some(e),
                        swap_output_notes: Vec::new(),
                    },
                };
                let _ = reply.send(resp);
            }
            if compute_snapshot.is_some() || pq_state_snapshot.is_some() {
                let _ = sidecar_tx.send((compute_snapshot, pq_state_snapshot));
            }

            if !included_tx_blobs.is_empty()
                || pacer.is_on_demand()
                || current_height <= 3
                || current_height % 10 == 0
            {
                tracing::info!(
                    height = current_height,
                    view,
                    txs = included_tx_blobs.len(),
                    block_ms,
                    app_hash = %hex::encode(last_app_hash),
                    "finalized full Penumbra App + PQ Simplex + ZODA block"
                );
            }
            if post_chain_halted {
                tracing::warn!(
                    height = current_height,
                    app_version = post_app_version,
                    app_hash = %hex::encode(last_app_hash),
                    "GOVERNANCE UPGRADE HALT REACHED: stopping Simplex consensus cleanly; run `pd migrate simplex-upgrade --home <data_dir>` and restart upgraded pd"
                );
                if let Some((ref p2p_handle, _)) = replicated_driver {
                    p2p_handle.shutdown();
                }
                break;
            }
            view += 1;
        }
    });

    // Build full Penumbra gRPC + gRPC-Web router (`DexService`, `SimulationService`, `CompactBlock`, etc.)
    let grpc_routes = penumbra_sdk_app::rpc::routes(&storage, simplex_proxy, true)?
        .into_axum_router()
        .layer(CorsLayer::permissive());

    // Run the Orchard deposit scanner ONLY in non-replicated devnet/testnet mode!
    // In mainnet/replicated consensus mode, background HTTP tasks MUST NEVER mutate `g.pool`
    // or `g.evm_qmdb` outside Simplex consensus (causes instant AppHash divergence!).
    if !mainnet_mode && replicated_handle_for_http.is_none() {
    if let Some(scanner_vault) = zcash_vault.clone() {
        let scanner_bridge = pq_bridge.clone();
        let scanner_pq_path = data_dir.join("pq_pool_state.postcard");
        tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let (zidecar_url, last_scanned, ivk_ext, network_label) = match scanner_vault.lock() {
                Ok(zv) => (
                    zv.zidecar_url.clone(),
                    zv.last_scanned_height,
                    zv.ivk_ext.clone(),
                    zv.network_label.clone(),
                ),
                Err(_) => break,
            };
            let tip = match crate::zcash_scanner::zidecar_get_tip(&zidecar_url).await {
                Ok((h, _)) => h,
                Err(e) => {
                    if let Ok(mut zv) = scanner_vault.lock() {
                        zv.scanner_connected = false;
                        zv.last_error = Some(e);
                    }
                    continue;
                }
            };
            let min_confirmations: u32 = std::env::var("ZCASH_MIN_CONFIRMATIONS")
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(if network_label == "main" { 10 } else { 3 })
                .max(1);
            let safe_tip = tip.saturating_sub(min_confirmations.saturating_sub(1));
            // On first boot of a fresh vault, start scanning near the safe tip (last 20 blocks).
            let start = if last_scanned == 0 {
                safe_tip.saturating_sub(20).max(1)
            } else {
                last_scanned.saturating_add(1)
            };
            if let Ok(mut zv) = scanner_vault.lock() {
                zv.tip_height = tip;
                zv.scanner_connected = true;
                zv.last_error = None;
                if last_scanned == 0 {
                    zv.last_scanned_height = start.saturating_sub(1);
                    let _ = zv.save();
                }
            }
            if start > safe_tip {
                continue;
            }
            let end = start.saturating_add(199).min(safe_tip);
            let blocks =
                match crate::zcash_scanner::zidecar_get_compact_blocks(&zidecar_url, start, end)
                    .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        if let Ok(mut zv) = scanner_vault.lock() {
                            zv.last_error = Some(e);
                        }
                        continue;
                    }
                };

            let mut decrypted = Vec::new();
            for blk in &blocks {
                for act in &blk.actions {
                    if let Some(d) = crate::zcash_scanner::decrypt_compact_action(
                        &ivk_ext, act, blk.height, false,
                    ) {
                        decrypted.push(d);
                    }
                }
                for act in &blk.ironwood_actions {
                    if let Some(d) = crate::zcash_scanner::decrypt_compact_action(
                        &ivk_ext, act, blk.height, true,
                    ) {
                        decrypted.push(d);
                    }
                }
            }

            let mut minted_any = false;
            for dep in decrypted {
                let nf_hex = hex::encode(dep.nullifier);
                let recipient_pq_addr = match scanner_vault.lock() {
                    Ok(zv) => {
                        if zv.seen_nullifiers.contains(&nf_hex) {
                            continue;
                        }
                        match zv.routes.get(&dep.recipient_raw) {
                            Some(addr) => addr.clone(),
                            None => continue,
                        }
                    }
                    Err(_) => break,
                };
                let Some(pq_addr) =
                    penumbra_pq_pool::PqAddress::from_penumbra2_string(&recipient_pq_addr)
                else {
                    tracing::warn!(
                        recipient = %recipient_pq_addr,
                        "zcash scanner: skipping deposit for invalid Penumbra PQ address"
                    );
                    continue;
                };
                let rseed = blake3_hash(b"penumbra2-zcash-deposit-rseed-v1", &dep.nullifier);
                let note = penumbra_pq_pool::PqNote::new(
                    asset_id_from_denom("TAZ"),
                    dep.value_zat,
                    pq_addr,
                    rseed,
                );
                let cm = note.commitment();

                let mint_outcome: Result<(u64, EscrowDepositReceipt), String> = (|| {
                    let mut g = scanner_bridge
                        .lock()
                        .map_err(|_| "bridge lock poisoned".to_string())?;
                    let chain_tag = "zcash-orchard".to_string();
                    let replay_key = (chain_tag.clone(), nf_hex.clone());
                    let qmdb_key = format!("escrow/deposits/{chain_tag}/{nf_hex}").into_bytes();
                    if g.seen_escrow_deposits.contains(&replay_key)
                        || g.evm_qmdb.get(&qmdb_key).is_some()
                    {
                        return Err("already minted".to_string());
                    }
                    let att = DepositAttestation {
                        chain_tag: chain_tag.clone(),
                        genesis_hash: if network_label == "main" {
                            "00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08"
                                .to_string()
                        } else {
                            "05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38"
                                .to_string()
                        },
                        branch_id: dep.pool.to_string(),
                        block_hash: hex::encode(dep.cmx),
                        confirmations: tip.saturating_sub(dep.block_height).saturating_add(1) as i64,
                        txid: nf_hex.clone(),
                        amount: dep.value_zat,
                        recipient_pq_addr: recipient_pq_addr.clone(),
                    };
                    let digest = att.digest();
                    let epoch = g.pool.nullifiers.current_epoch;
                    let total_power: u64 = g
                        .proxy_registry
                        .vaults
                        .values()
                        .map(|v| v.voting_power)
                        .fold(0u64, |a, b| a.saturating_add(b));
                    let authorized_indices: Vec<usize> = g
                        .proxy_registry
                        .vaults
                        .keys()
                        .copied()
                        .filter(|&i| {
                            g.proxy_registry
                                .is_authorized(i, EscrowProxyScope::DEPOSIT_WATCH, epoch)
                        })
                        .collect();
                    let (view, sigs, signed_power) =
                        sign_proxy_quorum_monotonic(&mut g, &authorized_indices, &digest);
                    let cert = DepositQuorumCert {
                        attestation: att,
                        view,
                        signatures: sigs,
                    };
                    verify_deposit_quorum_via_proxy(&cert, &g.proxy_registry, epoch)
                        .map_err(|e| format!("proxy quorum failed: {e}"))?;
                    g.security_budget
                        .check_and_record_mint(false, dep.value_zat)
                        .map_err(|e| e.to_string())?;
                    let pos = g
                        .pool
                        .insert_bridge_note_commitment(cm)
                        .map_err(|e| format!("pq pool insert failed: {e}"))?;
                    let _ = g.evm_qmdb.put(
                        qmdb_key,
                        format!("{}:{}", dep.value_zat, recipient_pq_addr).into_bytes(),
                    );
                    g.evm_qmdb
                        .commit()
                        .map_err(|e| format!("qmdb commit failed: {e}"))?;
                    g.seen_escrow_deposits.insert(replay_key);
                    let receipt = EscrowDepositReceipt {
                        chain: chain_tag,
                        l1_txid: nf_hex.clone(),
                        amount: dep.value_zat,
                        recipient_pq_addr: recipient_pq_addr.clone(),
                        attestation_digest: hex::encode(digest),
                        quorum_voting_power: signed_power,
                        total_voting_power: total_power,
                        verified_via_proxy_nft: true,
                        timestamp_ms: now_unix_ms(),
                    };
                    g.deposits.insert(0, receipt.clone());
                    g.deposits.truncate(50);
                    if let Ok(bytes) = postcard::to_allocvec(&g.pool) {
                        persist_pq_pool_fsync(&scanner_pq_path, &bytes);
                    }
                    Ok((pos, receipt))
                })();

                match mint_outcome {
                    Ok((pos, _)) => {
                        minted_any = true;
                        tracing::info!(
                            zcash_height = dep.block_height,
                            pool = dep.pool,
                            value_zat = dep.value_zat,
                            pq_position = pos,
                            recipient = %recipient_pq_addr,
                            "minted real shielded TAZ note from live Zcash transaction"
                        );
                        if let Ok(mut zv) = scanner_vault.lock() {
                            let znet = zv.network_label.clone();
                            zv.seen_nullifiers.insert(nf_hex.clone());
                            zv.minted_notes
                                .push(crate::zcash_scanner::ZcashMintedNoteRecord {
                                    recipient_pq_addr,
                                    zcash_network: znet,
                                    zcash_pool: dep.pool.to_string(),
                                    zcash_block_height: dep.block_height,
                                    zcash_nullifier_hex: nf_hex,
                                    zcash_cmx_hex: hex::encode(dep.cmx),
                                    value_zat: dep.value_zat,
                                    asset: "TAZ".to_string(),
                                    pq_position: pos,
                                    pq_commitment_hex: hex::encode(cm),
                                    pq_rseed_hex: hex::encode(rseed),
                                    pq_note_hex: postcard::to_allocvec(&note)
                                        .map(hex::encode)
                                        .unwrap_or_default(),
                                    minted_at_ms: now_unix_ms(),
                                });
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            zcash_height = dep.block_height,
                            error = %e,
                            "zcash scanner: skipped deposit mint"
                        );
                    }
                }
            }

            if let Ok(mut zv) = scanner_vault.lock() {
                if end > zv.last_scanned_height {
                    zv.last_scanned_height = end;
                    if minted_any || end % 20 == 0 || end == safe_tip {
                        let _ = zv.save();
                    }
                }
            }
        }
    });
    }
    }

    let custody_rpc_token = std::env::var("PENUMBRA_CUSTODY_RPC_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let faucet_limiter = Arc::new(SlidingWindowLimiter::new(
        env_usize_or("PENUMBRA_FAUCET_RPM", DEFAULT_FAUCET_RPM),
        Duration::from_secs(60),
    ));
    let submit_tx_limiter = Arc::new(SlidingWindowLimiter::new(
        env_usize_or("PENUMBRA_SUBMIT_RPS", DEFAULT_SUBMIT_TX_RPS),
        Duration::from_secs(1),
    ));
    let public_mutation_limiter = Arc::new(SlidingWindowLimiter::new(
        env_usize_or("PENUMBRA_PUBLIC_MUTATION_RPM", DEFAULT_PUBLIC_MUTATION_RPM),
        Duration::from_secs(60),
    ));
    let flyclient_limiter = Arc::new(SlidingWindowLimiter::new(
        env_usize_or("PENUMBRA_FLYCLIENT_RPM", DEFAULT_FLYCLIENT_RPM),
        Duration::from_secs(60),
    ));
    let zcash_intents_path = data_dir.join("zcash_intent_escrow.json");
    let zcash_intents_net = std::env::var("ZCASH_NETWORK").unwrap_or_else(|_| "test".to_string());
    let zcash_intents_escrow = crate::zcash_intent_light_client::ZcashIntentEscrow::load_or_create(
        &zcash_intents_path,
        &zcash_intents_net,
    )
    .map_err(|e| anyhow!("init zero-FROST Zcash intent escrow: {e}"))?;
    let zcash_intents = Arc::new(Mutex::new(zcash_intents_escrow));
    let is_replicated_p2p = replicated_handle_for_http.is_some();
    let pq_http_state = PqHttpState {
        bridge: pq_bridge,
        dex_candles,
        preverify_cache: preverify_cache_for_http,
        faucet_limiter,
        submit_tx_limiter,
        public_mutation_limiter,
        flyclient_limiter,
        zcash_vault,
        zcash_intents,
        custody_rpc_url,
        custody_rpc_token,
        replicated_handle: replicated_handle_for_http,
        observer_bootstrap_url: observer_bootstrap_url_for_http,
        pq_submit: pq_tx_sender,
        v1_submit: v1_tx_sender_http,
        faucet_submit: faucet_sender,
        ibc_relay_submit: ibc_relay_sender,
        dex_mm_close_submit: dex_mm_close_sender,
        is_replicated_p2p,
        mainnet_mode,
        external_custody_only,
        admin_token: load_admin_token_from_env(),
    };
    validate_admin_bind(admin_rpc_bind, pq_http_state.admin_token.as_deref())?;
    let tm_http_state = pq_http_state.clone();
    let mut public_router = Router::new()
        .route("/status", get(handle_pq_status))
        .route("/upgrade/status", get(handle_upgrade_status))
        .route("/network/bootstrap", get(handle_network_bootstrap))
        .route("/consensus/blocks", get(handle_consensus_blocks))
        .route("/consensus/validators", get(handle_consensus_validators))
        .route("/consensus/bridge-status", get(handle_consensus_bridge_status))
        .route("/consensus/epoch-rotation/:epoch/proof", get(handle_epoch_rotation_proof))
        .route("/consensus/faults", get(handle_consensus_faults))
        .route("/witness/:pos", get(handle_pq_witness))
        .route("/submit_tx", post(handle_pq_submit_tx))
        .route("/zoda_verify_latest", get(handle_pq_zoda_verify_latest))
        .route("/da/pins", get(handle_da_pins))
        .route("/da/blob", post(handle_da_blob_upload))
        .route("/da/blob/:hash", get(handle_da_blob_get))
        .route("/evm/info", get(handle_evm_info))
        .route("/evm/withdrawals", get(handle_evm_withdrawals))
        .route("/evm/withdrawals/:seq/proof", get(handle_evm_withdrawal_proof))
        .route("/migrate/info", get(handle_migrate_info))
        .route("/pq/solvency", get(handle_pq_solvency))
        .route("/pq/notes", get(handle_pq_notes))
        .route("/chain/tape", get(handle_chain_tape))
        .route("/dex/executions", get(handle_dex_executions))
        .route("/dex/candles", get(handle_dex_candles))
        .route("/dex/pairs", get(handle_dex_pairs))
        .route("/dex/archive.bin", get(handle_dex_archive))
        .route("/dex/intents", get(handle_dex_intents_list))
        .route("/dex/intents/submit", post(handle_dex_intent_submit))
        .route("/dex/intents/fill", post(handle_dex_intent_fill))
        .route("/dex/intents/cancel", post(handle_dex_intent_cancel))
        .route("/dex/intents/retry-release", post(handle_dex_intent_retry_release))
        .route("/syndicates/rollups", get(handle_syndicate_rollups_list))
        .route("/syndicates/rollups/:id", get(handle_syndicate_rollup_get))
        .route("/syndicates/rollups/:id/da/:height", get(handle_syndicate_rollup_da_get))
        .route("/syndicates/rollups/register", post(handle_syndicate_rollup_register))
        .route("/syndicates/rollups/collator", post(handle_syndicate_rollup_add_collator))
        .route("/syndicates/rollups/unbond", post(handle_syndicate_rollup_unbond))
        .route("/syndicates/rollups/claim-unbond", post(handle_syndicate_rollup_claim_unbond))
        .route("/syndicates/rollups/slash", post(handle_syndicate_rollup_slash))
        .route("/syndicates/rollups/deposit", post(handle_syndicate_rollup_deposit))
        .route("/syndicates/rollups/force-exit", post(handle_syndicate_rollup_force_exit))
        .route("/gov/tallies", get(handle_gov_tallies))
        .route("/gov/proposals", get(handle_gov_proposals))
        .route("/gov/vote-witness-bucket", post(handle_gov_vote_witness_bucket))
        .route("/lqt/vote-witness-bucket", post(handle_lqt_vote_witness_bucket))
        .route("/stake/delegations", get(handle_stake_delegations))
        .route("/auctions", get(handle_active_auctions))
        .route("/ibc/v1/status", get(handle_ibc_v1_status))
        .route("/ibc/v1/signed_header", get(handle_ibc_v1_signed_header))
        .route("/ibc/v1/packets", get(handle_ibc_v1_packets))
        .route("/bridge/eth/light-client", get(handle_eth_light_client_status))
        .route("/bridge/eth/update", post(handle_eth_update))
        .route("/bridge/eth/prove-deposit", post(handle_eth_prove_deposit))
        .route("/bridge/eth/register-claim", post(handle_eth_register_claim))
        .route("/bridge/bsc/light-client", get(handle_bsc_light_client_status))
        .route("/bridge/bsc/update", post(handle_bsc_update))
        .route("/bridge/bsc/register-claim", post(handle_bsc_register_claim))
        .route("/bridge/bsc/prove-deposit", post(handle_bsc_prove_deposit))
        .route("/bridge/tempo/status", get(handle_tempo_light_client_status))
        .route("/bridge/turnstile", get(handle_interop_turnstile_status))
        .route("/bridge/tempo/register-claim", post(handle_tempo_register_claim))
        .route("/bridge/tempo/header", post(handle_tempo_header))
        .route("/bridge/tempo/prove-deposit", post(handle_tempo_prove_deposit))
        .route("/bridge/base/light-client", get(handle_base_light_client_status))
        .route("/bridge/base/update", post(handle_base_update))
        .route("/bridge/base/register-claim", post(handle_base_register_claim))
        .route("/bridge/base/prove-deposit", post(handle_base_prove_deposit))
        .route("/bridge/arb/light-client", get(handle_arb_light_client_status))
        .route("/bridge/arb/update", post(handle_arb_update))
        .route("/bridge/arb/register-claim", post(handle_arb_register_claim))
        .route("/bridge/arb/prove-deposit", post(handle_arb_prove_deposit))
        .route("/bridge/inj/light-client", get(handle_inj_light_client_status))
        .route("/bridge/inj/update", post(handle_inj_update))
        .route("/bridge/inj/register-claim", post(handle_inj_register_claim))
        .route("/bridge/inj/prove-deposit", post(handle_inj_prove_deposit))
        .route("/bridge/dot/light-client", get(handle_dot_light_client_status))
        .route("/bridge/dot/update", post(handle_dot_update))
        .route("/bridge/dot/register-claim", post(handle_dot_register_claim))
        .route("/bridge/dot/prove-deposit", post(handle_dot_prove_deposit))
        .route("/bridge/fast/info", get(handle_fast_bridge_info))
        .route("/bridge/fast/intents", get(handle_fast_bridge_intents))
        .route(
            "/bridge/fast/register-intent",
            post(handle_fast_bridge_register_intent),
        )
        .route("/bridge/fast/fill", post(handle_fast_bridge_fill))
        .route("/bridge/zcash/info", get(handle_zcash_intent_info))
        .route("/bridge/zcash/intents", get(handle_zcash_intents_list))
        .route("/bridge/zcash/headers", post(handle_zcash_header_submit))
        .route(
            "/bridge/zcash/intents/register",
            post(handle_zcash_intent_register),
        )
        .route(
            "/bridge/zcash/intents/settle",
            post(handle_zcash_intent_settle),
        )
        .route(
            "/bridge/zcash/intents/refund",
            post(handle_zcash_intent_refund),
        )
        .route("/registry.json", get(handle_registry_json))
        .route("/icon/:hash", get(handle_icon_blob));

    if !is_replicated_p2p && !mainnet_mode {
        public_router = public_router
            .route("/ibc/v1/relay", post(handle_ibc_v1_relay))
            .route("/faucet/pow/info", get(handle_pow_faucet_info))
            .route("/faucet/pow/challenge", post(handle_pow_faucet_challenge))
            .route("/faucet/pow/submit", post(handle_pow_faucet_submit))
            .route("/faucet/pow/claim", post(handle_pow_faucet_claim));
    }

    // Public testnet routes (proof/burn-verified or non-minting). Privileged/operator/devnet
    // mutation routes are mounted EXCLUSIVELY on the loopback admin listener (`admin_router`).
    if !mainnet_mode {
        public_router = public_router
            .route("/escrow/withdraw", post(handle_escrow_withdraw))
            .route("/evm/withdraw", post(handle_evm_withdraw))
            .route("/migrate/pool", post(handle_migrate_pool))
            .route("/gov/proposals", post(handle_gov_create_proposal))
            .route("/compute/market", get(handle_compute_market))
            .route("/compute/models", get(handle_compute_models))
            .route("/escrow/info", get(handle_escrow_info))
            .route("/escrow/zcash-address", get(handle_escrow_zcash_address))
            .route("/launch/tokens", get(handle_launch_tokens))
            .route("/margin/markets", get(handle_margin_markets))
            .route("/tournament/status", get(handle_tournament_status))
            .route("/chat/messages", get(handle_chat_messages))
            .route("/chat/verify", post(handle_chat_verify))
            .route("/market/listings", get(handle_market_listings))
            .route("/market/vendors", get(handle_market_vendors))
            .route("/market/court", get(handle_market_court))
            .route("/market/guilds", get(handle_market_guilds))
            .route("/pq/escrows", get(handle_pq_escrows));
    }

    // Experimental devnet modules are compiled OUT when `devnet-experimental` feature is disabled.
    // All experimental mutation POST routes are mounted ONLY in single-node non-mainnet mode AND
    // guarded by `require_privileged_middleware` (never exposed on public replicated/mainnet nodes).
    #[cfg(feature = "devnet-experimental")]
    if !mainnet_mode {
        public_router = public_router.route("/perps/markets", get(handle_perps_markets));
    }
    #[cfg(feature = "devnet-experimental")]
    let mut exp_mutations_router: Option<Router<PqHttpState>> = None;
    #[cfg(feature = "devnet-experimental")]
    if !mainnet_mode && !is_replicated_p2p {
        let exp_mutations = Router::new()
            .route("/escrow/room/open", post(handle_escrow_room_open))
            .route("/escrow/room/settle", post(handle_escrow_room_settle))
            .route("/launch/create", post(handle_launch_create))
            .route("/launch/trade", post(handle_launch_trade))
            .route("/launch/propose", post(handle_launch_propose))
            .route("/launch/vote", post(handle_launch_vote))
            .route("/launch/execute", post(handle_launch_execute))
            .route("/launch/lp", post(handle_launch_add_lp))
            .route("/launch/subscribe", post(handle_launch_subscribe))
            .route("/launch/finalize", post(handle_launch_finalize))
            .route("/launch/derivative/open", post(handle_launch_derivative_open))
            .route("/launch/derivative/settle", post(handle_launch_derivative_settle))
            .route("/launch/legal", post(handle_launch_attach_legal))
            .route("/launch/treasury/allocate", post(handle_launch_treasury_allocate))
            .route("/perps/open", post(handle_perps_open))
            .route("/perps/margin", post(handle_perps_margin))
            .route("/perps/close", post(handle_perps_close))
            .route("/perps/mark", post(handle_perps_mark))
            .route("/margin/offer", post(handle_margin_post_offer))
            .route("/margin/offer/cancel", post(handle_margin_cancel_offer))
            .route("/margin/open", post(handle_margin_open))
            .route("/margin/collateral", post(handle_margin_add_collateral))
            .route("/margin/close", post(handle_margin_close))
            .route("/margin/challenge", post(handle_margin_challenge))
            .route("/margin/respond", post(handle_margin_respond))
            .route("/margin/sweep", post(handle_margin_sweep))
            .route("/margin/auction/bid", post(handle_margin_auction_bid))
            .route("/tournament/vote", post(handle_tournament_vote))
            .route("/tournament/record-lp", post(handle_tournament_record_lp))
            .route("/chat/send", post(handle_chat_send))
            .route("/market/guild/register", post(handle_market_guild_register))
            .route("/market/governance/config", post(handle_market_gov_config))
            .route("/market/juror/register", post(handle_market_juror_register))
            .route("/market/create", post(handle_market_create))
            .route("/market/buy", post(handle_market_buy))
            .route("/market/confirm", post(handle_market_confirm))
            .route("/market/propose-split", post(handle_market_propose_split))
            .route("/market/accept-split", post(handle_market_accept_split))
            .route("/market/auto-settle", post(handle_market_auto_settle))
            .route("/market/dispute", post(handle_market_dispute))
            .route("/market/open-dispute", post(handle_market_dispute))
            .route("/market/evidence", post(handle_market_evidence))
            .route("/market/escalate", post(handle_market_escalate))
            .route("/market/juror/commit", post(handle_market_juror_commit))
            .route("/market/juror/reveal", post(handle_market_juror_reveal))
            .route("/market/court/tally", post(handle_market_court_tally))
            .route("/market/appeal/fund", post(handle_market_appeal_fund))
            .route("/market/court/finalize", post(handle_market_court_finalize))
            .route("/market/review", post(handle_market_review))
            .layer(axum::middleware::from_fn_with_state(
                pq_http_state.clone(),
                require_privileged_middleware,
            ));
        exp_mutations_router = Some(exp_mutations);
    }

    // Dedicated loopback-only admin/operator router (physically unmounted on public :26657!).
    // Auth middleware runs BEFORE Axum body/JSON extractors so unauthenticated requests with
    // empty/malformed bodies fail closed with HTTP 403 rather than leaking 422 validation errors.
    async fn require_privileged_middleware(
        State(st): State<PqHttpState>,
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let peer = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0)
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        if let Err((status, msg)) =
            require_privileged_caller(peer, req.headers(), st.admin_token.as_deref())
        {
            return (status, msg).into_response();
        }
        next.run(req).await
    }

    let mut privileged_router = Router::new()
        .route("/bridge/eth/bootstrap", post(handle_eth_bootstrap))
        .route("/bridge/bsc/bootstrap", post(handle_bsc_bootstrap))
        .route("/bridge/inj/bootstrap", post(handle_inj_bootstrap))
        .route("/bridge/dot/bootstrap", post(handle_dot_bootstrap))
        .route("/bridge/zcash/bootstrap", post(handle_zcash_bootstrap));
    if mainnet_mode {
        privileged_router =
            privileged_router.route("/gov/proposals", post(handle_gov_create_proposal));
    }

    if !is_replicated_p2p && !mainnet_mode {
        privileged_router = privileged_router
            .route("/pq/devnet_faucet", post(handle_devnet_pq_faucet))
            .route("/dex/mm/close_and_refund", post(handle_dex_mm_close_and_refund));
    }
    if !mainnet_mode && !is_replicated_p2p {
        privileged_router = privileged_router
            .route("/faucet", post(handle_testnet_faucet))
            .route("/sign_withdrawal", post(handle_pq_sign_withdrawal))
            .route("/escrow/deposit", post(handle_escrow_deposit))
            .route("/escrow/proxy/rotate", post(handle_escrow_proxy_rotate))
            .route("/escrow/proxy/slash", post(handle_escrow_proxy_slash))
            .route("/evm/deposit", post(handle_evm_deposit))
            .route("/ibc/v1/freeze_legacy", post(handle_ibc_v1_freeze_legacy))
            .route("/ibc/v1/reset_breaker", post(handle_ibc_v1_reset_breaker));
    }
    let privileged_router = privileged_router.layer(axum::middleware::from_fn_with_state(
        pq_http_state.clone(),
        require_privileged_middleware,
    ));
    let mut admin_router = public_router.clone().merge(privileged_router);
    #[cfg(feature = "devnet-experimental")]
    if let Some(ref exp_r) = exp_mutations_router {
        admin_router = admin_router.merge(exp_r.clone());
    }

    let cors_layer = if !mainnet_mode
        || std::env::var("PENUMBRA_CORS_PERMISSIVE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    {
        CorsLayer::permissive()
    } else if let Ok(raw_origins) = std::env::var("PENUMBRA_CORS_ORIGINS") {
        let origins: Vec<HeaderValue> = raw_origins
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter_map(|s| HeaderValue::from_str(s).ok())
            .collect();
        if origins.is_empty() {
            CorsLayer::new()
        } else {
            CorsLayer::new()
                .allow_origin(tower_http::cors::AllowOrigin::list(origins))
                .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
                .allow_headers([header::CONTENT_TYPE, header::ACCEPT])
        }
    } else {
        CorsLayer::new()
    };

    let log_empty_block_interval_ms = pq_http_state
        .bridge
        .lock()
        .map(|g| g.empty_block_interval_ms)
        .unwrap_or(0);
    let flyclient_router = Router::new()
        .route("/bridge/zcash/flyclient", post(handle_zcash_flyclient_submit))
        .route("/syndicates/rollups/submit-block", post(handle_syndicate_rollup_submit_block))
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024));
    let mut pq_router = public_router
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .merge(flyclient_router)
        .layer(cors_layer.clone());
    #[cfg(feature = "devnet-experimental")]
    if let Some(exp_r) = exp_mutations_router {
        // Keep privileged experimental mutation routes OUTSIDE `CorsLayer::permissive()`
        // so untrusted web origins cannot issue cross-origin requests to loopback devnet nodes.
        pq_router = pq_router.merge(exp_r.layer(axum::extract::DefaultBodyLimit::max(1024 * 1024)));
    }
    let pq_router = pq_router.with_state(pq_http_state.clone());
    let admin_router = admin_router
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .with_state(pq_http_state);

    let tm_rpc_bind = SocketAddr::new(pq_rpc_bind.ip(), pq_rpc_bind.port().saturating_add(1));
    let tm_router = Router::new()
        .route("/", post(handle_tm_jsonrpc_post))
        .route("/:method", get(handle_tm_jsonrpc_get))
        .layer(axum::extract::DefaultBodyLimit::max(1024 * 1024))
        .layer(cors_layer)
        .with_state(tm_http_state);

    let pq_listener = tokio::net::TcpListener::bind(pq_rpc_bind)
        .await
        .with_context(|| format!("failed to bind PQ RPC on {pq_rpc_bind}"))?;
    let admin_listener = tokio::net::TcpListener::bind(admin_rpc_bind)
        .await
        .with_context(|| format!("failed to bind privileged admin RPC on {admin_rpc_bind}"))?;
    let tm_listener = tokio::net::TcpListener::bind(tm_rpc_bind)
        .await
        .with_context(|| format!("failed to bind CometBFT JSON-RPC shim on {tm_rpc_bind}"))?;

    tracing::info!(
        %grpc_bind,
        %pq_rpc_bind,
        %admin_rpc_bind,
        %tm_rpc_bind,
        %chain_id,
        slot_ms,
        empty_block_interval_ms = log_empty_block_interval_ms,
        validators,
        seed_dex,
        "pd simplex-start READY (Penumbra gRPC + public PQ RPC + loopback admin RPC + CometBFT shim!)"
    );

    let grpc_task = tokio::spawn(
        axum_server::bind(grpc_bind).serve(grpc_routes.into_make_service()),
    );
    let pq_task = tokio::spawn(async move {
        axum::serve(
            pq_listener,
            pq_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    let admin_task = tokio::spawn(async move {
        axum::serve(
            admin_listener,
            admin_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    let tm_task = tokio::spawn(async move { axum::serve(tm_listener, tm_router).await });

    tokio::select! {
        r = grpc_task => { r??; }
        r = pq_task => { r??; }
        r = admin_task => { r??; }
        r = tm_task => { r??; }
    }
    Ok(())
}

#[cfg(test)]
mod pacer_tests {
    use super::*;

    #[test]
    fn startup_emits_immediately_then_idles() {
        let mut pacer = BlockPacer::new(2_000, 60_000);
        assert!(pacer.is_on_demand());
        let t0 = Instant::now();
        assert_eq!(pacer.next_wait_mode(t0, false), BlockWaitMode::Active(Duration::ZERO));

        pacer.record_block(t0, false);
        assert_eq!(
            pacer.next_wait_mode(t0, false),
            BlockWaitMode::Idle {
                min_slot_wait: Duration::from_millis(2_000),
                heartbeat_wait: Duration::from_millis(60_000),
            }
        );
    }

    #[test]
    fn activity_triggers_single_followup_block_then_idles() {
        let mut pacer = BlockPacer::new(2_000, 60_000);
        let t0 = Instant::now();
        pacer.record_block(t0, true);

        // Immediately after a non-empty block, schedule 1 active follow-up for Header(H+1).app_hash = JMT(H).
        assert_eq!(
            pacer.next_wait_mode(t0 + Duration::from_millis(500), false),
            BlockWaitMode::Active(Duration::from_millis(1_500))
        );

        // Follow-up block itself is empty -> return to idle heartbeat mode.
        let t1 = t0 + Duration::from_millis(2_000);
        pacer.record_block(t1, false);
        assert_eq!(
            pacer.next_wait_mode(t1 + Duration::from_millis(300), false),
            BlockWaitMode::Idle {
                min_slot_wait: Duration::from_millis(1_700),
                heartbeat_wait: Duration::from_millis(59_700),
            }
        );
    }

    #[test]
    fn overflow_stays_active_even_without_followup() {
        let mut pacer = BlockPacer::new(2_000, 60_000);
        let t0 = Instant::now();
        pacer.record_block(t0, false);
        assert_eq!(
            pacer.next_wait_mode(t0 + Duration::from_millis(400), true),
            BlockWaitMode::Active(Duration::from_millis(1_600))
        );
    }

    #[test]
    fn zero_or_small_interval_keeps_continuous_mode() {
        for interval in [0u64, 500, 2_000] {
            let mut pacer = BlockPacer::new(2_000, interval);
            assert!(!pacer.is_on_demand(), "interval={interval}");
            let t0 = Instant::now();
            pacer.record_block(t0, false);
            assert_eq!(
                pacer.next_wait_mode(t0 + Duration::from_millis(750), false),
                BlockWaitMode::Active(Duration::from_millis(1_250)),
                "interval={interval}"
            );
        }
    }

    #[test]
    fn idle_min_slot_wait_clamps_to_zero() {
        let mut pacer = BlockPacer::new(2_000, 60_000);
        let t0 = Instant::now();
        pacer.record_block(t0, false);
        assert_eq!(
            pacer.next_wait_mode(t0 + Duration::from_millis(10_000), false),
            BlockWaitMode::Idle {
                min_slot_wait: Duration::ZERO,
                heartbeat_wait: Duration::from_millis(50_000),
            }
        );
        assert_eq!(
            pacer.next_wait_mode(t0 + Duration::from_millis(70_000), false),
            BlockWaitMode::Idle {
                min_slot_wait: Duration::ZERO,
                heartbeat_wait: Duration::ZERO,
            }
        );
    }

    #[test]
    fn simplex_epoch_state_roundtrip_and_epoch3_roots_match() {
        let tmp = std::env::temp_dir().join(format!(
            "penumbra2-simplex-epoch-state-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut proofs = BTreeMap::new();
        proofs.insert(1, vec![0xaa, 0xbb, 0xcc]);
        proofs.insert(2, vec![0x11, 0x22]);
        proofs.insert(3, vec![0xde, 0xad, 0xbe, 0xef]);

        persist_simplex_epoch_state(&tmp, 1721, &proofs);
        let (loaded_view, loaded_proofs) =
            load_simplex_epoch_state(&tmp).expect("load persisted simplex epoch state");
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(loaded_view, 1721);
        assert_eq!(loaded_proofs, proofs);

        let initial_view = loaded_view.saturating_add(1);
        let initial_epoch = initial_view / 512;
        let initial_base_view = initial_epoch.saturating_mul(512);
        assert_eq!(initial_epoch, 3);
        assert_eq!(initial_base_view, 1536);

        let expected = crate::bridge_proofs::next_devnet_epoch_validators(3, 7, 1536, 4);
        assert_eq!(expected.len(), 7);
        for (i, want) in expected.iter().enumerate() {
            let seed = blake3_hash(
                b"penumbra2-simplex-epoch-seed",
                format!("{i}:{initial_epoch}").as_bytes(),
            );
            let node = SimplexValidatorNode::new(i, seed, initial_base_view, 4);
            let id = node.public_identity();
            assert_eq!(id.validator_id, want.validator_id);
            assert_eq!(id.epoch_root, want.epoch_root);
            assert_eq!(id.registration.base_view, want.base_view);
        }
    }

    #[test]
    fn consensus_ibcv2_burn_emits_qmdb_packet_idempotently() {
        use base64::Engine as _;
        use penumbra_consensus_simplex::QmdbStore;
        use crate::pq::ValidatorPublicEntry;

        let tmp = std::env::temp_dir().join(format!(
            "penumbra2-consensus-ibcv2-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let mut qmdb = QmdbStore::open(&tmp).expect("open qmdb");
        let mut pool = penumbra_pq_pool::PqShieldedPool::new();
        let recipient = [0x42u8; 20];
        let eff_hash = [0x99u8; 32];
        pool.pending_ibcv2_packets.push(penumbra_pq_pool::PendingIbcV2Packet {
            sequence: 7,
            evm_chain_id: 420_420_417,
            token_contract: [0u8; 20],
            asset_id: asset_id_from_denom("upenumbra"),
            amount: 1_000_000,
            recipient_evm_addr: recipient,
            tx_effect_hash: eff_hash,
        });

        let um_id = asset_id_from_denom("upenumbra");
        let mut next_seq = 1u64;
        let mut receipts = Vec::new();
        for pass in 0..2 {
            let mut emitted = 0usize;
            for pkt in pool.pending_ibcv2_packets.clone() {
                let bh = hex::encode(pkt.tx_effect_hash);
                let ck = format!("ibcv2/consumed_burns/{bh}");
                if qmdb.get(ck.as_bytes()).is_some() {
                    continue;
                }
                assert_eq!(pkt.asset_id, um_id);
                let seq = next_seq;
                next_seq += 1;
                let pk = format!("ibcv2/packets/{}/{}", pkt.evm_chain_id, seq);
                let pv = format!(
                    "{}:UM:{}:0x{}",
                    pkt.evm_chain_id,
                    pkt.amount,
                    hex::encode(pkt.recipient_evm_addr)
                );
                qmdb.put(ck.into_bytes(), format!("{}:{}", pkt.evm_chain_id, seq).into_bytes())
                    .expect("put consumed");
                qmdb.put(pk.as_bytes().to_vec(), pv.as_bytes().to_vec())
                    .expect("put pkt");
                let root = qmdb.commit().expect("commit");
                let proof = qmdb.prove_inclusion(pk.as_bytes()).expect("prove");
                assert!(penumbra_consensus_simplex::verify_qmdb_inclusion(
                    &root,
                    pk.as_bytes(),
                    pv.as_bytes(),
                    &proof
                ));
                receipts.push((seq, root, pk, pv, proof));
                emitted += 1;
            }
            if pass == 0 {
                assert_eq!(emitted, 1);
            } else {
                assert_eq!(emitted, 0, "idempotent replay must not double-emit");
            }
        }
        assert_eq!(receipts.len(), 1);
        let (seq, qmdb_root, pk, pv, host_proof) = &receipts[0];
        assert_eq!(*seq, 1);

        let mut nodes: Vec<SimplexValidatorNode> = (0..7)
            .map(|i| SimplexValidatorNode::new(i, [0x20u8 + i as u8; 32], 0, 4))
            .collect();
        let header = SimplexBlockHeader {
            height: 12,
            view: 3,
            parent_hash: [0u8; 32],
            app_state_root: *qmdb_root,
            zoda_root: [0xaa; 32],
            da_payload_bytes: 0,
            tx_count: 1,
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut nots = Vec::new();
        let mut fins = Vec::new();
        let mut pub_entries = Vec::new();
        for (i, n) in nodes.iter_mut().enumerate() {
            nots.push((i, b64.encode(n.sign_notarize_digest(header.view, &header.digest()).to_bytes())));
            fins.push((i, b64.encode(n.sign_finalize_fast(&header).0.to_bytes())));
            pub_entries.push(ValidatorPublicEntry::from_identity(&n.public_identity()));
        }
        let dto = crate::simplex_join::ArchivedBlockDto {
            header,
            slot_time_ms: 1_700_000_000_000,
            da_mode: "replicated_p2p".to_string(),
            v1_txs_b64: vec![],
            pq_txs_b64: vec![],
            notarize_votes_b64: nots,
            finalize_votes_b64: fins,
            post_app_hash_hex: hex::encode(*qmdb_root),
            executed_rollup_tx_hashes: None,
            executed_rollup_tx_proof: None,
        };
        let validators = crate::bridge_proofs::validator_entries_from_public(&pub_entries).expect("vals");
        let (proof_bytes, root_out) = crate::bridge_proofs::build_and_verify_bridge_packet_proof(
            &dto,
            host_proof,
            pk.as_bytes().to_vec(),
            pv.as_bytes().to_vec(),
            &validators,
        )
        .expect("self-verify consensus packet proof");
        assert_eq!(root_out, *qmdb_root);
        assert!(!proof_bytes.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
