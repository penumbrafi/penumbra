//! `07-tendermint` IBC v1 Light-Client & CometBFT JSON-RPC Bridge for 2-second Simplex BFT Consensus.
//!
//! Counterparty Cosmos chains (Osmosis, Noble, Celestia, Injective, Neutron, Cosmos Hub) verify
//! Penumbra's IBC v1 state proofs via the standard `07-tendermint` light client, which checks ONLY:
//! 1. A Tendermint `Header` committing to `chain_id`, `height`, `time`, `validators_hash`, and `app_hash`
//!    (Cnidarium JMT state root containing ICS-20 packet commitments),
//! 2. A `Commit` with >= 2/3 Ed25519 validator signatures over `CanonicalVote`, and
//! 3. Standard ICS-23 Merkle proofs against `app_hash`.
//!
//! Because `07-tendermint` is agnostic to how blocks were proposed or pipelined internally, having
//! Simplex validators co-sign the deterministic Tendermint `CanonicalVote` at every 2-second
//! Simplex finalization lets EVERY existing Cosmos IBC v1 channel verify Simplex BFT finality
//! natively — zero counterparty upgrades and zero `08-wasm` governance proposals required!
//!
//! This module also implements the exact CometBFT JSON-RPC 2.0 responses (`status`, `abci_info`,
//! `commit`, `validators`, `block_results`, `genesis`, `health`) so `~/rotko/hermes` connects
//! directly to `pd simplex-start` via standard `tendermint-rpc`!

use std::collections::BTreeMap;

use anyhow::{anyhow, ensure, Result};
use ed25519_consensus::{SigningKey, VerificationKey};
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tendermint::{
    abci,
    account,
    block::{
        header::Version, parts::Header as PartsHeader, signed_header::SignedHeader, Commit,
        CommitSig, Header, Height, Id as BlockId, Round,
    },
    chain::Id as ChainId,
    node,
    public_key::PublicKey,
    time::Time,
    validator::{Info as ValidatorInfo, Set as ValidatorSet},
    vote::{CanonicalVote, Power, Type as VoteType},
    AppHash, Hash, Signature,
};
use tendermint_proto::v0_37::types::CanonicalVote as RawCanonicalVote;
use tendermint_rpc::endpoint;

/// Public configuration spec for one `07-tendermint` validator consensus signer.
#[derive(Clone, Debug)]
pub enum ValidatorKeySpec {
    /// Local in-process Ed25519 seed (devnets or legacy local keyfiles).
    LocalSeed {
        seed: [u8; 32],
        voting_power: u64,
        name: String,
    },
    /// External `pd kms-signer` HTTP endpoint (ZERO raw Ed25519 keys held by `pd`).
    RemoteKms {
        pubkey_bytes: [u8; 32],
        kms_url: String,
        auth_token: Option<String>,
        voting_power: u64,
        name: String,
    },
}

/// Internal signing backend per validator.
#[derive(Clone)]
enum ValidatorSignerBackend {
    Local(SigningKey),
    RemoteKms {
        endpoint: String,
        auth_token: Option<String>,
        expected_pk: [u8; 32],
    },
}

/// Prepared `07-tendermint` signing job extracted without holding any mutex across network I/O.
pub struct PreparedFinalizedBlock {
    height: u64,
    time: Time,
    header: Header,
    block_hash: Hash,
    block_id: BlockId,
    round: Round,
    chain_id_str: String,
    sign_bytes: Vec<u8>,
    total_voting_power: u128,
    signers: Vec<(account::Id, u64, ValidatorSignerBackend)>,
}

/// A single Simplex validator's Ed25519 consensus signer used for `07-tendermint` commit co-signing.
#[derive(Clone)]
struct SimplexConsensusValidator {
    slot_index: usize,
    signer: ValidatorSignerBackend,
    info: ValidatorInfo,
}

/// Maximum recent blocks retained in the in-memory CometBFT JSON-RPC ring buffer (~2.3 hours at 2s slots).
const MAX_RETAINED_HEADERS: usize = 4096;

/// Maintains the `07-tendermint` compatible validator set, signed headers, and ABCI block events
/// produced by Simplex BFT finalization at every 2-second block.
pub struct SimplexTendermintBridge {
    chain_id: ChainId,
    genesis_time: Time,
    validators: Vec<SimplexConsensusValidator>,
    validator_set: ValidatorSet,
    validators_hash: Hash,
    /// Pending validator set update staged for `H+2` (CometBFT delayed activation).
    next_validators: Option<Vec<SimplexConsensusValidator>>,
    next_validator_set: Option<ValidatorSet>,
    next_validators_hash: Hash,
    /// Historical active validator sets indexed by block height (capped to `MAX_RETAINED_HEADERS`).
    validator_sets_by_height: BTreeMap<u64, ValidatorSet>,
    proposer_address: account::Id,
    proposer_info: ValidatorInfo,
    last_block_id: Option<BlockId>,
    last_commit_hash: Option<Hash>,
    /// Exact JMT root committed at the latest block `H` (returned in `/abci_info`, embedded in `Header(H + 1).app_hash`).
    last_committed_app_hash: [u8; 32],
    /// Recent signed headers indexed by block height (capped to `MAX_RETAINED_HEADERS`).
    signed_headers: BTreeMap<u64, SignedHeader>,
    /// Recent ABCI tx / end-block events indexed by block height (capped to `MAX_RETAINED_HEADERS`).
    block_events: BTreeMap<u64, Vec<abci::Event>>,
    /// Indexed relayed tx results (`tx_hash_hex -> (height, events)`) for `/tx` and `/tx_search`.
    tx_events: BTreeMap<String, (u64, Vec<abci::Event>)>,
}

/// JSON-serializable summary of a `07-tendermint` signed header produced by Simplex consensus.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimplexSignedHeaderDto {
    pub chain_id: String,
    pub height: u64,
    pub time_rfc3339: String,
    pub block_hash: String,
    pub app_hash: String,
    pub validators_hash: String,
    pub signer_count: usize,
    pub total_validators: usize,
    pub signed_header: SignedHeader,
    pub validator_set: ValidatorSet,
}

/// Persistent checkpoint of `07-tendermint` IBC light-client continuity state across restarts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SimplexTendermintCheckpoint {
    pub chain_id: String,
    pub last_block_id: Option<BlockId>,
    pub last_commit_hash: Option<Hash>,
    pub last_committed_app_hash: [u8; 32],
    pub latest_height: u64,
    #[serde(default)]
    pub validator_set: Option<ValidatorSet>,
    #[serde(default)]
    pub next_validator_set: Option<ValidatorSet>,
    #[serde(default)]
    pub next_validators_hash: Option<Hash>,
}

impl SimplexTendermintBridge {
    /// Construct a `07-tendermint` bridge from mixed local or remote KMS validator specs.
    pub fn from_validator_specs(
        chain_id_str: &str,
        key_specs: Vec<ValidatorKeySpec>,
    ) -> Result<Self> {
        if key_specs.is_empty() {
            return Err(anyhow!("at least one consensus validator key is required"));
        }
        let chain_id: ChainId = chain_id_str
            .parse()
            .map_err(|e| anyhow!("invalid chain_id for tendermint bridge: {e}"))?;

        let mut validators = Vec::with_capacity(key_specs.len());
        let mut infos = Vec::with_capacity(key_specs.len());
        for (idx, spec) in key_specs.into_iter().enumerate() {
            let (signer, vk_bytes, vp, name) = match spec {
                ValidatorKeySpec::LocalSeed {
                    seed,
                    voting_power,
                    name,
                } => {
                    let sk = SigningKey::from(seed);
                    let pk = sk.verification_key().to_bytes();
                    (ValidatorSignerBackend::Local(sk), pk, voting_power, name)
                }
                ValidatorKeySpec::RemoteKms {
                    pubkey_bytes,
                    kms_url,
                    auth_token,
                    voting_power,
                    name,
                } => {
                    let endpoint = kms_url.trim().trim_end_matches('/').to_string();
                    ensure!(!endpoint.is_empty(), "remote KMS URL must not be empty");
                    // Validate pubkey bytes early.
                    let _ = VerificationKey::try_from(pubkey_bytes)
                        .map_err(|e| anyhow!("invalid remote KMS Ed25519 pubkey for {name}: {e}"))?;
                    (
                        ValidatorSignerBackend::RemoteKms {
                            endpoint,
                            auth_token,
                            expected_pk: pubkey_bytes,
                        },
                        pubkey_bytes,
                        voting_power,
                        name,
                    )
                }
            };
            let pub_key = PublicKey::from_raw_ed25519(&vk_bytes)
                .ok_or_else(|| anyhow!("failed to build tendermint ed25519 public key"))?;
            let address = account::Id::from(pub_key);
            let power = Power::try_from(vp.max(1))
                .map_err(|e| anyhow!("invalid validator voting power: {e}"))?;
            let info = ValidatorInfo {
                address,
                pub_key,
                power,
                name: Some(name),
                proposer_priority: 0.into(),
            };
            infos.push(info.clone());
            validators.push(SimplexConsensusValidator {
                slot_index: idx,
                signer,
                info,
            });
        }
        let proposer_info = infos[0].clone();
        let proposer_address = proposer_info.address;
        let validator_set = ValidatorSet::new(infos, Some(proposer_info.clone()));
        let validators_hash = validator_set.hash();
        let genesis_time = Time::from_unix_timestamp(1_735_689_600, 0)
            .map_err(|e| anyhow!("genesis time: {e}"))?;

        Ok(Self {
            chain_id,
            genesis_time,
            validators,
            validator_set,
            validators_hash,
            next_validators: None,
            next_validator_set: None,
            next_validators_hash: validators_hash,
            validator_sets_by_height: BTreeMap::new(),
            proposer_address,
            proposer_info,
            last_block_id: None,
            last_commit_hash: None,
            last_committed_app_hash: [0u8; 32],
            signed_headers: BTreeMap::new(),
            block_events: BTreeMap::new(),
            tx_events: BTreeMap::new(),
        })
    }

    /// Construct a `07-tendermint` bridge from explicit operator Ed25519 validator keys
    /// `(ed25519_seed_32, voting_power, name)` — used for mainnet / local keyfile deployments.
    pub fn from_validator_keys(
        chain_id_str: &str,
        key_specs: Vec<([u8; 32], u64, String)>,
    ) -> Result<Self> {
        let specs = key_specs
            .into_iter()
            .map(|(seed, voting_power, name)| ValidatorKeySpec::LocalSeed {
                seed,
                voting_power,
                name,
            })
            .collect();
        Self::from_validator_specs(chain_id_str, specs)
    }

    /// Stage on-chain Penumbra staking validator power updates (`app.cometbft_validator_updates()`)
    /// for delayed CometBFT `07-tendermint` activation: sets `next_validators_hash` for block `H+1`
    /// and promotes the updated set to active at block `H+2`.
    /// Returns `(updated_count, Vec<(validator_index, new_power)>)`.
    pub fn apply_validator_updates(
        &mut self,
        updates: &[tendermint::validator::Update],
    ) -> (usize, Vec<(usize, u64)>) {
        if updates.is_empty() {
            return (0, Vec::new());
        }
        let mut staged = self
            .next_validators
            .clone()
            .unwrap_or_else(|| self.validators.clone());
        let mut applied = 0usize;
        let mut power_deltas = Vec::new();
        let mut to_remove: Vec<PublicKey> = Vec::new();
        let total_validators = staged.len();
        for upd in updates {
            let new_power: u64 = upd.power.value();
            for v in staged.iter_mut() {
                if v.info.pub_key == upd.pub_key {
                    if new_power == 0 {
                        if total_validators.saturating_sub(to_remove.len()) > 1
                            && !to_remove.contains(&upd.pub_key)
                        {
                            to_remove.push(upd.pub_key);
                            applied += 1;
                            power_deltas.push((v.slot_index, 0));
                        }
                    } else if v.info.power.value() != new_power {
                        if let Ok(p) = Power::try_from(new_power) {
                            v.info.power = p;
                            applied += 1;
                            power_deltas.push((v.slot_index, new_power));
                        }
                    }
                    break;
                }
            }
        }
        if !to_remove.is_empty() {
            staged.retain(|v| !to_remove.contains(&v.info.pub_key));
        }
        if applied > 0 {
            let infos: Vec<ValidatorInfo> = staged.iter().map(|v| v.info.clone()).collect();
            let proposer_info = infos[0].clone();
            let next_set = ValidatorSet::new(infos, Some(proposer_info));
            let next_hash = next_set.hash();
            self.next_validators = Some(staged);
            self.next_validator_set = Some(next_set);
            self.next_validators_hash = next_hash;
            tracing::info!(
                applied,
                next_validators_hash = %self.next_validators_hash,
                "staged Penumbra staking validator updates for next block in 07-tendermint IBC bridge"
            );
        }
        (applied, power_deltas)
    }

    /// Record the active validator set used to sign `height`, then promote any staged
    /// `next_validators` into active state for the subsequent block (CometBFT H+1 -> H+2).
    fn record_height_and_rotate_validator_set(&mut self, height: u64) {
        self.validator_sets_by_height
            .insert(height, self.validator_set.clone());
        while self.validator_sets_by_height.len() > MAX_RETAINED_HEADERS {
            if let Some(oldest) = self.validator_sets_by_height.keys().next().copied() {
                self.validator_sets_by_height.remove(&oldest);
            } else {
                break;
            }
        }
        if let (Some(next_vals), Some(next_set)) =
            (self.next_validators.take(), self.next_validator_set.take())
        {
            self.proposer_info = next_set.validators()[0].clone();
            self.proposer_address = self.proposer_info.address;
            self.validators = next_vals;
            self.validators_hash = next_set.hash();
            self.validator_set = next_set;
            self.next_validators_hash = self.validators_hash;
        }
    }

    /// Persist IBC light-client continuity checkpoint (`last_block_id`, `last_commit_hash`,
    /// `last_committed_app_hash`) atomically to disk so `07-tendermint` clients survive restarts.
    pub fn save_checkpoint(&self, path: &std::path::Path) -> Result<()> {
        let latest_height = self
            .signed_headers
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0);
        let cp = SimplexTendermintCheckpoint {
            chain_id: self.chain_id.as_str().to_string(),
            last_block_id: self.last_block_id,
            last_commit_hash: self.last_commit_hash,
            last_committed_app_hash: self.last_committed_app_hash,
            latest_height,
            validator_set: Some(self.validator_set.clone()),
            next_validator_set: self.next_validator_set.clone(),
            next_validators_hash: Some(self.next_validators_hash),
        };
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let bytes = serde_json::to_vec(&cp)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(
            "{}.{}.{}.tmp",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("checkpoint"),
            std::process::id(),
            seq
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        let wres = f.write_all(&bytes).and_then(|_| f.sync_all());
        drop(f);
        if let Err(e) = wres {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        #[cfg(unix)]
        penumbra_pq_pool::sync_parent_dir(path)?;
        Ok(())
    }

    /// Restore IBC light-client continuity checkpoint from disk after a node restart.
    ///
    /// All fields are validated and rebuilt into local variables before mutating `self` so a
    /// corrupt or mismatched checkpoint never leaves the bridge in a half-updated state.
    pub fn load_checkpoint(&mut self, path: &std::path::Path) -> Result<bool> {
        if !path.exists() {
            return Ok(false);
        }
        let bytes = std::fs::read(path)?;
        let cp: SimplexTendermintCheckpoint = serde_json::from_slice(&bytes)?;
        if cp.chain_id != self.chain_id.as_str() {
            return Ok(false);
        }

        let mut new_val_state: Option<(
            tendermint::account::Id,
            tendermint::validator::Info,
            Vec<SimplexConsensusValidator>,
            Hash,
            ValidatorSet,
        )> = None;
        let mut new_next_val_state: Option<(
            Option<Vec<SimplexConsensusValidator>>,
            Option<ValidatorSet>,
            Hash,
        )> = None;

        if cp.validator_set.is_some() || cp.next_validator_set.is_some() {
            let mut known_signers: Vec<SimplexConsensusValidator> = self.validators.clone();
            if let Some(ref staged) = self.next_validators {
                for sv in staged {
                    if !known_signers
                        .iter()
                        .any(|k| k.info.pub_key == sv.info.pub_key)
                    {
                        known_signers.push(sv.clone());
                    }
                }
            }
            let rebuild_signers =
                |vs: &ValidatorSet| -> Result<Vec<SimplexConsensusValidator>> {
                    ensure!(
                        !vs.validators().is_empty(),
                        "checkpoint validator set must not be empty"
                    );
                    let mut out = Vec::with_capacity(vs.validators().len());
                    for val_info in vs.validators() {
                        let matched = known_signers
                            .iter()
                            .find(|k| k.info.pub_key == val_info.pub_key)
                            .ok_or_else(|| {
                                anyhow!(
                                    "checkpoint references validator {} with no configured signer",
                                    val_info.address
                                )
                            })?;
                        out.push(SimplexConsensusValidator {
                            slot_index: matched.slot_index,
                            signer: matched.signer.clone(),
                            info: val_info.clone(),
                        });
                    }
                    out.sort_by_key(|v| v.slot_index);
                    Ok(out)
                };

            let effective_validators_hash = if let Some(vs) = cp.validator_set {
                let rebuilt = rebuild_signers(&vs)?;
                let hash = vs.hash();
                let proposer_info = vs
                    .proposer()
                    .clone()
                    .unwrap_or_else(|| vs.validators()[0].clone());
                new_val_state = Some((proposer_info.address, proposer_info, rebuilt, hash, vs));
                hash
            } else {
                self.validators_hash
            };

            if let Some(next_vs) = cp.next_validator_set {
                let next_hash = next_vs.hash();
                if let Some(saved_hash) = cp.next_validators_hash {
                    ensure!(
                        saved_hash == next_hash,
                        "checkpoint next_validators_hash mismatch: saved={saved_hash}, computed={next_hash}"
                    );
                }
                let rebuilt_next = rebuild_signers(&next_vs)?;
                new_next_val_state = Some((Some(rebuilt_next), Some(next_vs), next_hash));
            } else {
                if let Some(saved_hash) = cp.next_validators_hash {
                    ensure!(
                        saved_hash == effective_validators_hash,
                        "checkpoint next_validators_hash mismatch when next_validator_set is absent: saved={saved_hash}, expected={effective_validators_hash}"
                    );
                }
                new_next_val_state = Some((None, None, effective_validators_hash));
            }
        } else if let Some(saved_next_hash) = cp.next_validators_hash {
            new_next_val_state = Some((
                self.next_validators.clone(),
                self.next_validator_set.clone(),
                saved_next_hash,
            ));
        }

        // Validation succeeded for all fields: commit atomically to `self`.
        self.last_block_id = cp.last_block_id;
        self.last_commit_hash = cp.last_commit_hash;
        self.last_committed_app_hash = cp.last_committed_app_hash;
        if let Some((prop_addr, prop_info, rebuilt, hash, vs)) = new_val_state {
            self.proposer_address = prop_addr;
            self.proposer_info = prop_info;
            self.validators = rebuilt;
            self.validators_hash = hash;
            self.validator_set = vs;
        }
        if let Some((next_vals, next_vs, next_hash)) = new_next_val_state {
            self.next_validators = next_vals;
            self.next_validator_set = next_vs;
            self.next_validators_hash = next_hash;
        }
        Ok(true)
    }

    /// Construct a deterministic `N`-validator `07-tendermint` bridge for `chain_id`.
    pub fn new(chain_id_str: &str, validator_count: usize) -> Result<Self> {
        let count = validator_count.max(1);
        let chain_id: ChainId = chain_id_str
            .parse()
            .map_err(|e| anyhow!("invalid chain_id for tendermint bridge: {e}"))?;

        let mut validators = Vec::with_capacity(count);
        let mut infos = Vec::with_capacity(count);

        for idx in 0..count {
            let mut h = Sha256::new();
            h.update(b"penumbra2-simplex-07-tendermint-val-v1");
            h.update(chain_id_str.as_bytes());
            h.update((idx as u64).to_le_bytes());
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&h.finalize());

            let signing_key = SigningKey::from(seed);
            let vk_bytes = signing_key.verification_key().to_bytes();
            let pub_key = PublicKey::from_raw_ed25519(&vk_bytes)
                .ok_or_else(|| anyhow!("failed to build tendermint ed25519 public key"))?;
            let address = account::Id::from(pub_key);
            let power = Power::try_from(100u64)
                .map_err(|e| anyhow!("invalid validator voting power: {e}"))?;
            let info = ValidatorInfo {
                address,
                pub_key,
                power,
                name: Some(format!("penumbra2-simplex-val-{idx}")),
                proposer_priority: 0.into(),
            };
            infos.push(info.clone());
            validators.push(SimplexConsensusValidator {
                slot_index: idx,
                signer: ValidatorSignerBackend::Local(signing_key),
                info,
            });
        }

        let proposer_info = infos
            .first()
            .cloned()
            .ok_or_else(|| anyhow!("empty validator set"))?;
        let proposer_address = proposer_info.address;
        let validator_set = ValidatorSet::new(infos, None);
        let validators_hash = validator_set.hash();
        let genesis_time = Time::from_unix_timestamp(1_765_000_000, 0)
            .map_err(|e| anyhow!("invalid genesis time: {e}"))?;

        Ok(Self {
            chain_id,
            genesis_time,
            validators,
            validator_set,
            validators_hash,
            next_validators: None,
            next_validator_set: None,
            next_validators_hash: validators_hash,
            validator_sets_by_height: BTreeMap::new(),
            proposer_address,
            proposer_info,
            last_block_id: None,
            last_commit_hash: None,
            last_committed_app_hash: [0u8; 32],
            signed_headers: BTreeMap::new(),
            block_events: BTreeMap::new(),
            tx_events: BTreeMap::new(),
        })
    }

    pub fn validators_hash(&self) -> Hash {
        self.validators_hash
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    pub fn proposer_address(&self) -> account::Id {
        self.proposer_address
    }

    /// Record ABCI events emitted at `height` (e.g. IBC `send_packet`, `recv_packet`, `update_client`)
    /// so Hermes's `/block_results` and `/tx_search` queries see them cleanly.
    pub fn record_block_events(&mut self, height: u64, events: Vec<abci::Event>) {
        if events.is_empty() {
            return;
        }
        self.block_events.entry(height).or_default().extend(events);
        while self.block_events.len() > MAX_RETAINED_HEADERS {
            if let Some(oldest) = self.block_events.keys().next().copied() {
                self.block_events.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Record a relayed IBC transaction hash and its emitted ABCI events for `/tx` & `/tx_search`.
    pub fn record_tx_events(&mut self, tx_hash_hex: String, height: u64, events: Vec<abci::Event>) {
        self.tx_events.insert(tx_hash_hex.to_uppercase(), (height, events));
        while self.tx_events.len() > MAX_RETAINED_HEADERS {
            if let Some(oldest) = self.tx_events.keys().next().cloned() {
                self.tx_events.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Prepare a `07-tendermint` signing job synchronously (no I/O) so callers never hold a mutex
    /// across async remote KMS HTTP requests.
    pub fn prepare_finalized_block(
        &self,
        height: u64,
        timestamp_ms: u64,
        header_app_hash: [u8; 32],
    ) -> Result<PreparedFinalizedBlock> {
        let time = Time::from_unix_timestamp(
            (timestamp_ms / 1000) as i64,
            ((timestamp_ms % 1000) * 1_000_000) as u32,
        )
        .map_err(|e| anyhow!("invalid block timestamp: {e}"))?;
        let tm_height: Height = height
            .try_into()
            .map_err(|e| anyhow!("invalid tendermint height {height}: {e}"))?;

        let canonical_vals = self.validator_set.validators();
        let proposer = canonical_vals
            .get((height as usize) % canonical_vals.len())
            .map(|v| v.address)
            .unwrap_or(self.proposer_address);

        let header = Header {
            version: Version { block: 11, app: 0 },
            chain_id: self.chain_id.clone(),
            height: tm_height,
            time,
            last_block_id: self.last_block_id,
            last_commit_hash: self.last_commit_hash,
            data_hash: Some(Hash::Sha256([0u8; 32])),
            validators_hash: self.validators_hash,
            next_validators_hash: self.next_validators_hash,
            consensus_hash: Hash::Sha256([2u8; 32]),
            app_hash: header_app_hash
                .to_vec()
                .try_into()
                .map_err(|e| anyhow!("invalid app_hash: {e}"))?,
            last_results_hash: Some(Hash::Sha256([0u8; 32])),
            evidence_hash: Some(Hash::Sha256([0u8; 32])),
            proposer_address: proposer,
        };

        let block_hash = header.hash();
        let part_set_header = PartsHeader::new(1, block_hash)
            .map_err(|e| anyhow!("invalid part_set_header: {e}"))?;
        let block_id = BlockId {
            hash: block_hash,
            part_set_header,
        };

        let round = Round::from(0u16);
        let canonical_vote = CanonicalVote {
            vote_type: VoteType::Precommit,
            height: tm_height,
            round,
            block_id: Some(block_id),
            timestamp: Some(time),
            chain_id: self.chain_id.clone(),
        };
        let sign_bytes =
            tendermint_proto::Protobuf::<RawCanonicalVote>::encode_length_delimited_vec(
                canonical_vote,
            );

        // Signatures must be ordered identically to `validator_set.validators()` (sorted by power desc, addr asc).
        let mut signers = Vec::with_capacity(self.validator_set.validators().len());
        let mut total_voting_power: u128 = 0;
        for val_info in self.validator_set.validators() {
            let signer = self
                .validators
                .iter()
                .find(|v| v.info.address == val_info.address)
                .map(|v| v.signer.clone())
                .ok_or_else(|| anyhow!("missing signing backend for validator"))?;
            let vp = val_info.power();
            total_voting_power = total_voting_power.saturating_add(u128::from(vp));
            signers.push((val_info.address, vp, signer));
        }

        Ok(PreparedFinalizedBlock {
            height,
            time,
            header,
            block_hash,
            block_id,
            round,
            chain_id_str: self.chain_id.as_str().to_string(),
            sign_bytes,
            total_voting_power,
            signers,
        })
    }

    /// Sign a [`PreparedFinalizedBlock`] concurrently across local keys and remote `pd kms-signer`
    /// endpoints, cryptographically verifying every returned Ed25519 signature.
    pub async fn sign_prepared_block(
        prepared: &PreparedFinalizedBlock,
        http: &reqwest::Client,
    ) -> Result<Vec<CommitSig>> {
        let sign_bytes_hex = hex::encode(&prepared.sign_bytes);
        let futs = prepared.signers.iter().map(|(addr, voting_power, signer)| {
            let addr = *addr;
            let voting_power = *voting_power;
            let signer = signer.clone();
            let http = http.clone();
            let chain_id = prepared.chain_id_str.clone();
            let height = prepared.height;
            let round = prepared.round.value();
            let sign_bytes = prepared.sign_bytes.clone();
            let sign_bytes_hex = sign_bytes_hex.clone();
            let time = prepared.time;
            async move {
                let sig_res: Result<[u8; 64]> = match signer {
                    ValidatorSignerBackend::Local(sk) => Ok(sk.sign(&sign_bytes).to_bytes()),
                    ValidatorSignerBackend::RemoteKms {
                        endpoint,
                        auth_token,
                        expected_pk,
                    } => async {
                        let url = format!("{endpoint}/sign-canonical-vote");
                        let mut req = http.post(&url).json(&crate::kms_signer::KmsSignVoteReq {
                            chain_id,
                            height,
                            round,
                            vote_type: 2, // VoteType::Precommit
                            sign_bytes_hex,
                        });
                        if let Some(ref tok) = auth_token {
                            req = req.bearer_auth(tok);
                        }
                        let resp = req
                            .send()
                            .await
                            .map_err(|e| anyhow!("remote KMS request to {url} failed: {e}"))?;
                        if !resp.status().is_success() {
                            let status = resp.status();
                            let body = resp.text().await.unwrap_or_default();
                            return Err(anyhow!(
                                "remote KMS {url} rejected CanonicalVote ({status}): {body}"
                            ));
                        }
                        let dto: crate::kms_signer::KmsSignVoteResp = resp
                            .json()
                            .await
                            .map_err(|e| anyhow!("invalid remote KMS JSON from {url}: {e}"))?;
                        let returned_pk = hex::decode(dto.ed25519_pubkey_hex.trim())
                            .map_err(|e| anyhow!("invalid KMS pubkey hex: {e}"))?;
                        ensure!(
                            returned_pk.as_slice() == expected_pk.as_slice(),
                            "remote KMS pubkey mismatch from {url}"
                        );
                        let raw_sig = hex::decode(dto.signature_hex.trim())
                            .map_err(|e| anyhow!("invalid KMS signature hex: {e}"))?;
                        let arr: [u8; 64] = raw_sig
                            .as_slice()
                            .try_into()
                            .map_err(|_| anyhow!("remote KMS signature must be 64 bytes"))?;
                        // Cryptographically verify every remote KMS signature before accepting!
                        let vk = VerificationKey::try_from(expected_pk)
                            .map_err(|e| anyhow!("invalid expected KMS pubkey: {e}"))?;
                        let sig = ed25519_consensus::Signature::from(arr);
                        vk.verify(&sig, &sign_bytes)
                            .map_err(|e| anyhow!("remote KMS Ed25519 signature verification failed: {e}"))?;
                        Ok(arr)
                    }
                    .await,
                };
                match sig_res {
                    Ok(sig_bytes) => {
                        let signature = Signature::try_from(sig_bytes.as_slice())
                            .map_err(|e| anyhow!("invalid ed25519 signature bytes: {e}"))?;
                        Ok::<(u64, CommitSig), anyhow::Error>((
                            voting_power,
                            CommitSig::BlockIdFlagCommit {
                                validator_address: addr,
                                timestamp: time,
                                signature: Some(signature),
                            },
                        ))
                    }
                    Err(e) => {
                        tracing::warn!(
                            validator = %addr,
                            height,
                            error = %e,
                            "remote KMS unavailable; recording BlockIdFlagAbsent for this validator"
                        );
                        Ok::<(u64, CommitSig), anyhow::Error>((0u64, CommitSig::BlockIdFlagAbsent))
                    }
                }
            }
        });
        let results = join_all(futs).await;
        let mut signatures = Vec::with_capacity(results.len());
        let mut signed_power: u128 = 0;
        for res in results {
            let (vp, sig) = res?;
            signed_power = signed_power.saturating_add(u128::from(vp));
            signatures.push(sig);
        }
        ensure!(
            prepared.total_voting_power > 0
                && signed_power.saturating_mul(3) > prepared.total_voting_power.saturating_mul(2),
            "insufficient 07-tendermint KMS quorum: signed_power={signed_power} total_voting_power={}",
            prepared.total_voting_power
        );
        Ok(signatures)
    }

    /// Advance deterministic `last_block_id`, `last_commit_hash`, and `last_committed_app_hash`
    /// without storing a `SignedHeader` (used when remote KMS refuses historical `BlockSync` replay
    /// so subsequent live-tip headers stay byte-for-byte identical to peers).
    pub fn advance_header_chain_without_commit(
        &mut self,
        prepared: PreparedFinalizedBlock,
        committed_app_hash: [u8; 32],
    ) {
        self.record_height_and_rotate_validator_set(prepared.height);
        self.last_committed_app_hash = committed_app_hash;
        self.last_block_id = Some(prepared.block_id);
        self.last_commit_hash = Some(Hash::Sha256({
            let mut h = Sha256::new();
            h.update(prepared.block_hash.as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            out
        }));
    }

    /// Assemble the signed `07-tendermint` header and commit it to bridge state.
    pub fn commit_signed_block(
        &mut self,
        prepared: PreparedFinalizedBlock,
        signatures: Vec<CommitSig>,
        committed_app_hash: [u8; 32],
    ) -> Result<SignedHeader> {
        let tm_height = prepared.header.height;
        let commit = Commit {
            height: tm_height,
            round: prepared.round,
            block_id: prepared.block_id,
            signatures,
        };
        let signed_header = SignedHeader::new(prepared.header, commit)
            .map_err(|e| anyhow!("failed to assemble tendermint SignedHeader: {e}"))?;

        self.last_committed_app_hash = committed_app_hash;
        self.last_block_id = Some(prepared.block_id);
        self.last_commit_hash = Some(Hash::Sha256({
            let mut h = Sha256::new();
            h.update(prepared.block_hash.as_bytes());
            let mut out = [0u8; 32];
            out.copy_from_slice(&h.finalize());
            out
        }));

        self.record_height_and_rotate_validator_set(prepared.height);
        self.signed_headers
            .insert(prepared.height, signed_header.clone());
        while self.signed_headers.len() > MAX_RETAINED_HEADERS {
            if let Some(oldest) = self.signed_headers.keys().next().copied() {
                self.signed_headers.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(signed_header)
    }

    /// Produce a `07-tendermint` spec-compliant `SignedHeader` synchronously (local keys only).
    ///
    /// Per CometBFT ABCI & ICS-23 semantics:
    /// - `header_app_hash` is `JMT(height - 1)` (so `Header(H + 1).app_hash == JMT(H)`, matching
    ///   Penumbra's IBC gRPC `proof_height = snapshot_height + 1`!).
    /// - `committed_app_hash` is `JMT(height)` (returned in `/abci_info`).
    pub fn sign_finalized_block(
        &mut self,
        height: u64,
        timestamp_ms: u64,
        header_app_hash: [u8; 32],
        committed_app_hash: [u8; 32],
    ) -> Result<SignedHeader> {
        let prepared = self.prepare_finalized_block(height, timestamp_ms, header_app_hash)?;
        let mut signatures = Vec::with_capacity(prepared.signers.len());
        for (addr, _, signer) in &prepared.signers {
            let sk = match signer {
                ValidatorSignerBackend::Local(sk) => sk,
                ValidatorSignerBackend::RemoteKms { endpoint, .. } => {
                    return Err(anyhow!(
                        "sync sign_finalized_block cannot invoke remote KMS endpoint {endpoint}; use sign_prepared_block"
                    ));
                }
            };
            let sig_bytes: [u8; 64] = sk.sign(&prepared.sign_bytes).to_bytes();
            let signature = Signature::try_from(sig_bytes.as_slice())
                .map_err(|e| anyhow!("invalid ed25519 signature bytes: {e}"))?;
            signatures.push(CommitSig::BlockIdFlagCommit {
                validator_address: *addr,
                timestamp: prepared.time,
                signature: Some(signature),
            });
        }
        self.commit_signed_block(prepared, signatures, committed_app_hash)
    }

    /// Return the signed header for `height` (or latest if `height` is `None`).
    pub fn signed_header_dto(&self, height: Option<u64>) -> Option<SimplexSignedHeaderDto> {
        let sh = self.signed_header(height)?;
        let signer_count = sh
            .commit
            .signatures
            .iter()
            .filter(|s| matches!(s, CommitSig::BlockIdFlagCommit { .. }))
            .count();
        let sh_height = sh.header.height.value();
        let vs = self
            .validator_sets_by_height
            .get(&sh_height)
            .cloned()
            .unwrap_or_else(|| self.validator_set.clone());
        Some(SimplexSignedHeaderDto {
            chain_id: sh.header.chain_id.to_string(),
            height: sh_height,
            time_rfc3339: sh.header.time.to_rfc3339(),
            block_hash: hex::encode(sh.header.hash().as_bytes()),
            app_hash: hex::encode(sh.header.app_hash.as_bytes()),
            validators_hash: hex::encode(sh.header.validators_hash.as_bytes()),
            signer_count,
            total_validators: vs.validators().len(),
            signed_header: sh.clone(),
            validator_set: vs,
        })
    }

    pub fn signed_header(&self, height: Option<u64>) -> Option<&SignedHeader> {
        match height {
            Some(h) => self.signed_headers.get(&h),
            None => self.signed_headers.values().next_back(),
        }
    }

    /// Standard CometBFT `/status` response consumable directly by `tendermint-rpc` & `~/rotko/hermes`.
    pub fn tm_status_response(&self) -> Result<endpoint::status::Response> {
        let latest = self
            .signed_header(None)
            .ok_or_else(|| anyhow!("no finalized simplex blocks yet"))?;
        let earliest = self
            .signed_headers
            .values()
            .next()
            .unwrap_or(latest);

        let node_info = node::Info {
            protocol_version: node::info::ProtocolVersionInfo {
                p2p: 8,
                block: 11,
                app: 0,
            },
            id: node::Id::new([0x22u8; 20]),
            listen_addr: serde_json::from_value(serde_json::json!("tcp://0.0.0.0:26656"))
                .map_err(|e| anyhow!("invalid listen_addr: {e}"))?,
            network: self.chain_id.clone(),
            version: serde_json::from_value(serde_json::json!("0.37.15"))
                .map_err(|e| anyhow!("invalid version: {e}"))?,
            channels: tendermint::channel::Channels::default(),
            moniker: "penumbra2-simplex"
                .parse()
                .map_err(|e| anyhow!("invalid moniker: {e}"))?,
            other: node::info::OtherInfo {
                tx_index: node::info::TxIndexStatus::On,
                rpc_address: "tcp://0.0.0.0:26658".to_string(),
            },
        };

        let sync_info = endpoint::status::SyncInfo {
            latest_block_hash: latest.header.hash(),
            latest_app_hash: latest.header.app_hash.clone(),
            latest_block_height: latest.header.height,
            latest_block_time: latest.header.time,
            earliest_block_hash: earliest.header.hash(),
            earliest_app_hash: earliest.header.app_hash.clone(),
            earliest_block_height: earliest.header.height,
            earliest_block_time: earliest.header.time,
            catching_up: false,
        };

        Ok(endpoint::status::Response {
            node_info,
            sync_info,
            validator_info: self.proposer_info.clone(),
        })
    }

    /// Standard CometBFT `/abci_info` response consumable directly by `tendermint-rpc` & `~/rotko/hermes`.
    pub fn tm_abci_info_response(&self) -> Result<endpoint::abci_info::Response> {
        let last_block_height = self
            .signed_header(None)
            .map(|sh| sh.header.height)
            .unwrap_or_else(|| Height::from(0u32));
        let last_block_app_hash = AppHash::try_from(self.last_committed_app_hash.to_vec())
            .map_err(|e| anyhow!("invalid committed app_hash: {e}"))?;
        Ok(endpoint::abci_info::Response {
            response: abci::response::Info {
                data: "penumbra-2-simplex".to_string(),
                version: "2.1.1".to_string(),
                app_version: 2,
                last_block_height,
                last_block_app_hash,
            },
        })
    }

    /// Standard CometBFT `/commit` response consumable directly by `tendermint-rpc` & `~/rotko/hermes`.
    pub fn tm_commit_response(&self, height: Option<u64>) -> Result<endpoint::commit::Response> {
        let sh = self
            .signed_header(height)
            .ok_or_else(|| anyhow!("signed header not found for requested height"))?;
        Ok(endpoint::commit::Response {
            signed_header: sh.clone(),
            canonical: true,
        })
    }

    /// Standard CometBFT `/validators` response consumable directly by `tendermint-rpc` & `~/rotko/hermes`.
    pub fn tm_validators_response(
        &self,
        height: Option<u64>,
    ) -> Result<endpoint::validators::Response> {
        let (block_height, vals) = match height {
            Some(h) => {
                let bh = Height::try_from(h).map_err(|e| anyhow!("invalid height: {e}"))?;
                let vs = if let Some(hist) = self.validator_sets_by_height.get(&h) {
                    hist.validators().clone()
                } else if self.signed_headers.contains_key(&h) {
                    self.validator_set.validators().clone()
                } else {
                    return Err(anyhow!(
                        "validators unavailable for requested height {h} (pruned or future)"
                    ));
                };
                (bh, vs)
            }
            None => {
                let bh = self
                    .signed_header(None)
                    .map(|sh| sh.header.height)
                    .unwrap_or_else(|| Height::from(1u32));
                (bh, self.validator_set.validators().clone())
            }
        };
        let total = vals.len() as i32;
        Ok(endpoint::validators::Response::new(block_height, vals, total))
    }

    /// Standard CometBFT `/block_results` response consumable directly by `tendermint-rpc` & `~/rotko/hermes`.
    /// Returns an explicit RPC error if the requested height is pruned or in the future (never silently empty!).
    pub fn tm_block_results_response(
        &self,
        height: Option<u64>,
    ) -> Result<endpoint::block_results::Response> {
        let sh = self
            .signed_header(height)
            .ok_or_else(|| anyhow!("block_results unavailable for requested height (pruned or future)"))?;
        let h_u64 = sh.header.height.value();
        let events = self.block_events.get(&h_u64).cloned().unwrap_or_default();
        Ok(endpoint::block_results::Response {
            height: sh.header.height,
            txs_results: Some(vec![]),
            finalize_block_events: vec![],
            begin_block_events: Some(vec![]),
            end_block_events: Some(events),
            validator_updates: vec![],
            consensus_param_updates: None,
            app_hash: sh.header.app_hash.clone(),
        })
    }

    /// Standard CometBFT `/header` response required by `PenumbraChain::query_application_status` in Hermes.
    pub fn tm_header_response(&self, height: Option<u64>) -> Result<serde_json::Value> {
        let sh = self
            .signed_header(height)
            .ok_or_else(|| anyhow!("header not found for requested height"))?;
        Ok(serde_json::json!({ "header": sh.header }))
    }

    /// Standard CometBFT `/block` response.
    pub fn tm_block_response(&self, height: Option<u64>) -> Result<serde_json::Value> {
        let sh = self
            .signed_header(height)
            .ok_or_else(|| anyhow!("block not found for requested height"))?;
        Ok(serde_json::json!({
            "block_id": sh.commit.block_id,
            "block": {
                "header": sh.header,
                "data": { "txs": [] },
                "evidence": { "evidence": [] },
                "last_commit": sh.commit,
            }
        }))
    }

    /// Standard CometBFT `/tx` response for Hermes transaction confirmation lookups.
    pub fn tm_tx_response(&self, hash_param: Option<&str>) -> Result<serde_json::Value> {
        let raw = hash_param
            .ok_or_else(|| anyhow!("missing tx hash param"))?
            .trim()
            .trim_matches('"')
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        // tendermint-rpc passes base64 or hex depending on GET vs POST; accept both
        let hash_upper = if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            raw.to_uppercase()
        } else {
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw)
                .map_err(|e| anyhow!("invalid tx hash encoding: {e}"))?;
            hex::encode(decoded).to_uppercase()
        };
        let (height, events) = self
            .tx_events
            .get(&hash_upper)
            .ok_or_else(|| anyhow!("tx {hash_upper} not found"))?;
        Ok(serde_json::json!({
            "hash": hash_upper,
            "height": height.to_string(),
            "index": 0,
            "tx_result": {
                "code": 0,
                "data": "",
                "log": "",
                "info": "",
                "gas_wanted": "0",
                "gas_used": "0",
                "events": events,
                "codespace": ""
            },
            "tx": ""
        }))
    }

    /// Standard CometBFT `/tx_search` response for Hermes packet-clearing queries.
    pub fn tm_tx_search_response(&self) -> serde_json::Value {
        let txs: Vec<serde_json::Value> = self
            .tx_events
            .iter()
            .map(|(hash, (h, evs))| {
                serde_json::json!({
                    "hash": hash,
                    "height": h.to_string(),
                    "index": 0,
                    "tx_result": {
                        "code": 0,
                        "data": "",
                        "log": "",
                        "info": "",
                        "gas_wanted": "0",
                        "gas_used": "0",
                        "events": evs,
                        "codespace": ""
                    },
                    "tx": ""
                })
            })
            .collect();
        let total = txs.len().to_string();
        serde_json::json!({
            "txs": txs,
            "total_count": total,
        })
    }

    /// Standard CometBFT `/block_search` response for Hermes block event queries.
    pub fn tm_block_search_response(&self) -> serde_json::Value {
        let blocks: Vec<serde_json::Value> = self
            .block_events
            .keys()
            .filter_map(|h| self.tm_block_response(Some(*h)).ok())
            .collect();
        let total = blocks.len().to_string();
        serde_json::json!({
            "blocks": blocks,
            "total_count": total,
        })
    }

    /// Standard CometBFT `/genesis` response consumable directly by `tendermint-rpc` & `~/rotko/hermes`.
    pub fn tm_genesis_response(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!({
            "genesis": {
                "genesis_time": self.genesis_time.to_rfc3339(),
                "chain_id": self.chain_id.to_string(),
                "initial_height": "1",
                "consensus_params": {
                    "block": { "max_bytes": "22020096", "max_gas": "-1" },
                    "evidence": { "max_age_num_blocks": "100000", "max_age_duration": "172800000000000", "max_bytes": "1048576" },
                    "validator": { "pub_key_types": ["ed25519"] },
                    "version": { "app": "0" }
                },
                "validators": self.validator_set.validators(),
                "app_hash": "",
                "app_state": {}
            }
        }))
    }

    /// Dispatch a CometBFT JSON-RPC 2.0 method (`status`, `abci_info`, `commit`, `validators`,
    /// `block_results`, `genesis`, `health`) and return the JSON `result` object.
    pub fn dispatch_tm_rpc(
        &self,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let parse_height = || -> Option<u64> {
            params.get("height").and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim_matches('"').parse::<u64>().ok()))
            })
        };
        match method {
            "status" => Ok(serde_json::to_value(self.tm_status_response()?)?),
            "abci_info" => Ok(serde_json::to_value(self.tm_abci_info_response()?)?),
            "header" => self.tm_header_response(parse_height()),
            "block" => self.tm_block_response(parse_height()),
            "commit" => Ok(serde_json::to_value(self.tm_commit_response(parse_height())?)?),
            "validators" => Ok(serde_json::to_value(self.tm_validators_response(parse_height())?)?),
            "block_results" => {
                Ok(serde_json::to_value(self.tm_block_results_response(parse_height())?)?)
            }
            "tx" => self.tm_tx_response(params.get("hash").and_then(|v| v.as_str())),
            "tx_search" => Ok(self.tm_tx_search_response()),
            "block_search" => Ok(self.tm_block_search_response()),
            "genesis" => self.tm_genesis_response(),
            "health" => Ok(serde_json::json!({})),
            other => Err(anyhow!("unsupported CometBFT RPC method: {other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tendermint_light_client_verifier::{
        options::Options,
        types::{TrustThreshold, TrustedBlockState, UntrustedBlockState},
        ProdVerifier, Verdict, Verifier,
    };

    #[test]
    fn simplex_headers_pass_real_07_tendermint_light_client_verifier() -> Result<()> {
        let mut bridge = SimplexTendermintBridge::new("penumbra2-testnet", 7)?;
        let base_ms: u64 = 1_765_000_000_000;

        let sh1 = bridge.sign_finalized_block(1, base_ms, [0x00u8; 32], [0x11u8; 32])?;
        let sh2 = bridge.sign_finalized_block(2, base_ms + 2_000, [0x11u8; 32], [0x22u8; 32])?;
        let _sh3 = bridge.sign_finalized_block(3, base_ms + 4_000, [0x22u8; 32], [0x33u8; 32])?;
        let _sh4 = bridge.sign_finalized_block(4, base_ms + 6_000, [0x33u8; 32], [0x44u8; 32])?;
        let sh5 = bridge.sign_finalized_block(5, base_ms + 8_000, [0x44u8; 32], [0x55u8; 32])?;

        // Verify ABCI off-by-one contract: Header(H+1).app_hash == JMT(H)!
        assert_eq!(sh2.header.app_hash.as_bytes(), &[0x11u8; 32]);
        assert_eq!(sh5.header.app_hash.as_bytes(), &[0x44u8; 32]);

        let verifier = ProdVerifier::default();
        let options = Options {
            trust_threshold: TrustThreshold::TWO_THIRDS,
            trusting_period: Duration::from_secs(14 * 86_400),
            clock_drift: Duration::from_secs(60),
        };
        let now = Time::from_unix_timestamp((base_ms / 1000) as i64 + 15, 0)
            .map_err(|e| anyhow!("{e}"))?;

        let make_trusted = || TrustedBlockState {
            chain_id: &sh1.header.chain_id,
            header_time: sh1.header.time,
            height: sh1.header.height,
            next_validators: bridge.validator_set(),
            next_validators_hash: bridge.validators_hash(),
        };

        // 1. Adjacent block verification (height 1 -> 2, 2-second Simplex slot)
        let untrusted_2 = UntrustedBlockState {
            signed_header: &sh2,
            validators: bridge.validator_set(),
            next_validators: Some(bridge.validator_set()),
        };
        assert_eq!(
            verifier.verify_update_header(untrusted_2, make_trusted(), &options, now),
            Verdict::Success
        );

        // 2. Skipping verification (height 1 -> 5, 8 seconds later)
        let untrusted_5 = UntrustedBlockState {
            signed_header: &sh5,
            validators: bridge.validator_set(),
            next_validators: Some(bridge.validator_set()),
        };
        assert_eq!(
            verifier.verify_update_header(untrusted_5, make_trusted(), &options, now),
            Verdict::Success
        );

        // 3. CometBFT JSON-RPC 2.0 round-trip verification matching `~/rotko/hermes` (`tendermint-rpc`)
        let status_v = bridge.dispatch_tm_rpc("status", &serde_json::json!({}))?;
        let status: endpoint::status::Response = serde_json::from_value(status_v)?;
        assert_eq!(status.sync_info.latest_block_height.value(), 5);
        assert_eq!(status.node_info.network.as_str(), "penumbra2-testnet");

        let commit_v = bridge.dispatch_tm_rpc("commit", &serde_json::json!({ "height": "5" }))?;
        let commit: endpoint::commit::Response = serde_json::from_value(commit_v)?;
        assert_eq!(commit.signed_header.header.height.value(), 5);

        let vals_v = bridge.dispatch_tm_rpc("validators", &serde_json::json!({ "height": "5" }))?;
        let vals: endpoint::validators::Response = serde_json::from_value(vals_v)?;
        assert_eq!(vals.validators.len(), 7);

        let abci_v = bridge.dispatch_tm_rpc("abci_info", &serde_json::json!({}))?;
        let abci: endpoint::abci_info::Response = serde_json::from_value(abci_v)?;
        assert_eq!(abci.response.last_block_height.value(), 5);

        let br_v = bridge.dispatch_tm_rpc("block_results", &serde_json::json!({ "height": "5" }))?;
        let br: endpoint::block_results::Response = serde_json::from_value(br_v)?;
        assert_eq!(br.height.value(), 5);

        let hdr_v = bridge.dispatch_tm_rpc("header", &serde_json::json!({ "height": "5" }))?;
        assert_eq!(hdr_v["header"]["height"].as_str(), Some("5"));
        // Pruned/future height must error instead of returning silent empty events
        assert!(bridge.dispatch_tm_rpc("block_results", &serde_json::json!({ "height": "999" })).is_err());

        // 4. Gate 3 checkpoint persistence across node restart preserves 07-tendermint continuity!
        let dir = tempfile::tempdir()?;
        let cp_path = dir.path().join("simplex_ibc_checkpoint.json");
        bridge.save_checkpoint(&cp_path)?;
        let mut restarted = SimplexTendermintBridge::new("penumbra2-testnet", 7)?;
        assert!(restarted.load_checkpoint(&cp_path)?);
        let sh6 = restarted.sign_finalized_block(6, base_ms + 10_000, [0x55u8; 32], [0x66u8; 32])?;
        assert_eq!(sh6.header.app_hash.as_bytes(), &[0x55u8; 32]);
        assert_eq!(sh6.header.last_block_id, Some(sh5.commit.block_id));
        let untrusted_6 = UntrustedBlockState {
            signed_header: &sh6,
            validators: restarted.validator_set(),
            next_validators: Some(restarted.validator_set()),
        };
        assert_eq!(
            verifier.verify_update_header(untrusted_6, make_trusted(), &options, now),
            Verdict::Success
        );
        Ok(())
    }

    #[tokio::test]
    async fn remote_kms_simplex_headers_pass_real_07_tendermint_light_client_verifier() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let chain_id = "penumbra2-testnet";
        let token = Some("kms-test-token".to_string());
        let mut specs = Vec::new();
        let mut tasks = Vec::new();

        for i in 0..4usize {
            let seed = [0x80u8.wrapping_add(i as u8); 32];
            let wm_path = dir.path().join(format!("val{i}.watermark.json"));
            let (router, pk_bytes) =
                crate::kms_signer::build_kms_router(chain_id.to_string(), zeroize::Zeroizing::new(seed), wm_path, token.clone())?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            tasks.push(tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            }));
            specs.push(ValidatorKeySpec::RemoteKms {
                pubkey_bytes: pk_bytes,
                kms_url: format!("http://{addr}"),
                auth_token: token.clone(),
                voting_power: 100,
                name: format!("kms-val-{i}"),
            });
        }

        // ZERO local Ed25519 keys held by SimplexTendermintBridge!
        let mut bridge = SimplexTendermintBridge::from_validator_specs(chain_id, specs)?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()?;
        let base_ms: u64 = 1_765_000_000_000;

        let mut headers = Vec::new();
        for h in 1..=5u64 {
            let header_hash = [(h - 1) as u8; 32];
            let commit_hash = [h as u8; 32];
            let prep = bridge.prepare_finalized_block(h, base_ms + (h - 1) * 2_000, header_hash)?;
            let sigs = SimplexTendermintBridge::sign_prepared_block(&prep, &http).await?;
            let sh = bridge.commit_signed_block(prep, sigs, commit_hash)?;
            headers.push(sh);
        }

        let verifier = ProdVerifier::default();
        let options = Options {
            trust_threshold: TrustThreshold::TWO_THIRDS,
            trusting_period: Duration::from_secs(14 * 86_400),
            clock_drift: Duration::from_secs(60),
        };
        let now = Time::from_unix_timestamp((base_ms / 1000) as i64 + 15, 0)
            .map_err(|e| anyhow!("{e}"))?;
        let trusted = TrustedBlockState {
            chain_id: &headers[0].header.chain_id,
            header_time: headers[0].header.time,
            height: headers[0].header.height,
            next_validators: bridge.validator_set(),
            next_validators_hash: bridge.validators_hash(),
        };
        let untrusted_5 = UntrustedBlockState {
            signed_header: &headers[4],
            validators: bridge.validator_set(),
            next_validators: Some(bridge.validator_set()),
        };
        assert_eq!(
            verifier.verify_update_header(untrusted_5, trusted, &options, now),
            Verdict::Success
        );

        for t in tasks {
            t.abort();
        }
        Ok(())
    }

    #[test]
    fn test_apply_validator_updates_delays_activation_and_tracks_history() -> Result<()> {
        let mut bridge = SimplexTendermintBridge::new("penumbra-2-test", 4)?;
        let base_ms: u64 = 1_765_000_000_000;
        let hash_before = bridge.validators_hash();
        let target_pk_1 = bridge.validators[1].info.pub_key;
        let target_pk_3 = bridge.validators[3].info.pub_key;

        // Commit H=1 under initial 4-validator set.
        let sh1 = bridge.sign_finalized_block(1, base_ms, [0x00u8; 32], [0x11u8; 32])?;
        assert_eq!(sh1.header.validators_hash, hash_before);
        assert_eq!(sh1.header.next_validators_hash, hash_before);

        // Stage removal of validator 1 after H=1: active set stays 4 until H+2!
        let remove_1 = tendermint::validator::Update {
            pub_key: target_pk_1,
            power: Power::from(0u32),
        };
        let (applied_1, deltas_1) = bridge.apply_validator_updates(&[remove_1]);
        assert_eq!(applied_1, 1);
        assert_eq!(deltas_1, vec![(1, 0)]);
        assert_eq!(bridge.validator_set().validators().len(), 4);
        assert_eq!(bridge.validators_hash(), hash_before);

        // H+1 (height 2): still signed by old 4-validator set, commits next_validators_hash = 3-val set.
        let sh2 = bridge.sign_finalized_block(2, base_ms + 2_000, [0x11u8; 32], [0x22u8; 32])?;
        assert_eq!(sh2.header.validators_hash, hash_before);
        assert_ne!(sh2.header.next_validators_hash, hash_before);
        assert_eq!(bridge.validator_set().validators().len(), 3);
        assert_eq!(bridge.validators_hash(), sh2.header.next_validators_hash);

        // H+2 (height 3): signed by the new 3-validator set!
        let sh3 = bridge.sign_finalized_block(3, base_ms + 4_000, [0x22u8; 32], [0x33u8; 32])?;
        assert_eq!(sh3.header.validators_hash, sh2.header.next_validators_hash);
        assert!(bridge
            .validator_set()
            .validators()
            .iter()
            .all(|v| v.pub_key != target_pk_1));

        // Historical /validators?height=2 returns pre-rotation (4), height=3 returns post-rotation (3).
        let vals_2 = bridge.tm_validators_response(Some(2))?;
        assert_eq!(vals_2.validators.len(), 4);
        let vals_3 = bridge.tm_validators_response(Some(3))?;
        assert_eq!(vals_3.validators.len(), 3);
        // Pruned/future height errors.
        assert!(bridge.tm_validators_response(Some(999)).is_err());

        // Stage second removal (validator 3) and advance two blocks to activate.
        let remove_3 = tendermint::validator::Update {
            pub_key: target_pk_3,
            power: Power::from(0u32),
        };
        let (applied_3, deltas_3) = bridge.apply_validator_updates(&[remove_3]);
        assert_eq!(applied_3, 1);
        assert_eq!(deltas_3, vec![(3, 0)]);
        let sh4 = bridge.sign_finalized_block(4, base_ms + 6_000, [0x33u8; 32], [0x44u8; 32])?;
        let sh5 = bridge.sign_finalized_block(5, base_ms + 8_000, [0x44u8; 32], [0x55u8; 32])?;
        assert_eq!(sh5.header.validators_hash, sh4.header.next_validators_hash);
        assert_eq!(bridge.validator_set().validators().len(), 2);
        assert!(bridge
            .validator_set()
            .validators()
            .iter()
            .all(|v| v.pub_key != target_pk_3));
        Ok(())
    }

    #[tokio::test]
    async fn test_3_of_4_kms_quorum_succeeds_with_one_unreachable_endpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let chain_id = "penumbra-2-q3";
        let mut specs = Vec::with_capacity(4);
        let mut tasks = Vec::new();
        for i in 0..4u8 {
            let seed = [0x90 + i; 32];
            if i < 3 {
                let wm_path = dir.path().join(format!("q3-val{i}.watermark.json"));
                let (router, pk_bytes) = crate::kms_signer::build_kms_router(
                    chain_id.to_string(),
                    zeroize::Zeroizing::new(seed),
                    wm_path,
                    None,
                )?;
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = listener.local_addr()?;
                tasks.push(tokio::spawn(async move {
                    let _ = axum::serve(listener, router).await;
                }));
                specs.push(ValidatorKeySpec::RemoteKms {
                    pubkey_bytes: pk_bytes,
                    kms_url: format!("http://{addr}"),
                    auth_token: None,
                    voting_power: 100,
                    name: format!("q3-val-{i}"),
                });
            } else {
                let pk_bytes = SigningKey::from(seed).verification_key().to_bytes();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let dead_addr = listener.local_addr()?;
                drop(listener);
                specs.push(ValidatorKeySpec::RemoteKms {
                    pubkey_bytes: pk_bytes,
                    kms_url: format!("http://{dead_addr}"),
                    auth_token: None,
                    voting_power: 100,
                    name: "q3-val-dead".to_string(),
                });
            }
        }

        let mut bridge = SimplexTendermintBridge::from_validator_specs(chain_id, specs)?;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_millis(400))
            .timeout(Duration::from_secs(2))
            .build()?;
        let base_ms = 1_750_000_000_000u64;
        let prep = bridge.prepare_finalized_block(1, base_ms, [0x11u8; 32])?;
        let sigs = SimplexTendermintBridge::sign_prepared_block(&prep, &http).await?;
        assert_eq!(sigs.len(), 4);
        assert_eq!(
            sigs.iter()
                .filter(|s| matches!(s, CommitSig::BlockIdFlagAbsent))
                .count(),
            1
        );
        let sh = bridge.commit_signed_block(prep, sigs, [0x22u8; 32])?;
        assert_eq!(sh.commit.signatures.len(), 4);

        for t in tasks {
            t.abort();
        }
        Ok(())
    }

    #[test]
    fn test_checkpoint_persists_active_and_staged_validator_sets_and_legacy_compat() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cp_path = dir.path().join("valset_cp.json");
        let base_ms: u64 = 1_765_000_000_000;

        let mut bridge = SimplexTendermintBridge::new("penumbra-2-valset-cp", 4)?;
        let hash_before = bridge.validators_hash();
        let pk_remove = bridge.validators[1].info.pub_key;
        let _sh1 = bridge.sign_finalized_block(1, base_ms, [0x00u8; 32], [0x11u8; 32])?;

        // Stage validator removal (for H+2 activation) and save checkpoint BEFORE H+1.
        let remove = tendermint::validator::Update {
            pub_key: pk_remove,
            power: Power::from(0u32),
        };
        let (applied, _) = bridge.apply_validator_updates(&[remove]);
        assert_eq!(applied, 1);
        let staged_next_hash = bridge.next_validators_hash;
        assert_ne!(staged_next_hash, hash_before);
        bridge.save_checkpoint(&cp_path)?;

        // Restart into a fresh 4-validator bridge and restore checkpoint.
        let mut restarted = SimplexTendermintBridge::new("penumbra-2-valset-cp", 4)?;
        assert!(restarted.load_checkpoint(&cp_path)?);
        assert_eq!(restarted.validator_set().validators().len(), 4);
        assert_eq!(restarted.validators_hash(), hash_before);
        assert_eq!(restarted.next_validators_hash, staged_next_hash);
        assert!(restarted.next_validators.is_some());

        // H+1 signs with 4-val set and commits staged next_validators_hash; H+2 activates 3-val set.
        let sh2 = restarted.sign_finalized_block(2, base_ms + 2_000, [0x11u8; 32], [0x22u8; 32])?;
        assert_eq!(sh2.header.validators_hash, hash_before);
        assert_eq!(sh2.header.next_validators_hash, staged_next_hash);
        assert_eq!(restarted.validator_set().validators().len(), 3);
        assert_eq!(restarted.validators_hash(), staged_next_hash);

        // Save again after promotion and confirm active 3-val set survives another restart.
        restarted.save_checkpoint(&cp_path)?;
        let mut restarted2 = SimplexTendermintBridge::new("penumbra-2-valset-cp", 4)?;
        assert!(restarted2.load_checkpoint(&cp_path)?);
        assert_eq!(restarted2.validator_set().validators().len(), 3);
        assert_eq!(restarted2.validators_hash(), staged_next_hash);
        assert!(restarted2.next_validators.is_none());

        // Legacy checkpoint JSON without the new validator fields still loads cleanly.
        let legacy_path = dir.path().join("legacy_cp.json");
        let legacy = serde_json::json!({
            "chain_id": "penumbra-2-valset-cp",
            "last_block_id": null,
            "last_commit_hash": null,
            "last_committed_app_hash": vec![0u8; 32],
            "latest_height": 0
        });
        std::fs::write(&legacy_path, serde_json::to_vec(&legacy)?)?;
        let mut legacy_bridge = SimplexTendermintBridge::new("penumbra-2-valset-cp", 4)?;
        assert!(legacy_bridge.load_checkpoint(&legacy_path)?);
        assert_eq!(legacy_bridge.validator_set().validators().len(), 4);
        Ok(())
    }

    #[test]
    fn test_prepared_finalized_block_total_voting_power_is_u128() -> Result<()> {
        let bridge = SimplexTendermintBridge::new("penumbra-2-vp128", 4)?;
        let prep = bridge.prepare_finalized_block(1, 1_765_000_000_000, [0xAAu8; 32])?;
        assert_eq!(
            std::mem::size_of_val(&prep.total_voting_power),
            std::mem::size_of::<u128>()
        );
        assert_eq!(prep.total_voting_power, 400u128);
        Ok(())
    }

    #[test]
    fn test_tm_validators_response_rejects_unknown_height_when_history_empty() -> Result<()> {
        let bridge = SimplexTendermintBridge::new("penumbra-2-empty-hist", 4)?;
        assert!(bridge.validator_sets_by_height.is_empty());
        assert!(bridge.signed_headers.is_empty());
        assert!(bridge.tm_validators_response(Some(1)).is_err());
        assert!(bridge.tm_validators_response(Some(42)).is_err());
        Ok(())
    }

    #[test]
    fn test_load_checkpoint_corrupted_next_validator_set_leaves_state_unchanged() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cp_path = dir.path().join("bad_cp.json");
        let mut bridge = SimplexTendermintBridge::new("penumbra-2-atomic-cp", 4)?;
        let orig_app_hash = [0x11u8; 32];
        bridge.last_committed_app_hash = orig_app_hash;
        let orig_val_hash = bridge.validators_hash();
        let orig_next_hash = bridge.next_validators_hash;
        let orig_val_count = bridge.validator_set().validators().len();

        // Save a valid checkpoint then corrupt next_validators_hash while changing validator_set & app_hash.
        let mut cp_val_set = bridge.validator_set().clone();
        let subset_vals: Vec<_> = cp_val_set.validators().iter().take(3).cloned().collect();
        cp_val_set = ValidatorSet::without_proposer(subset_vals);
        let cp = SimplexTendermintCheckpoint {
            chain_id: "penumbra-2-atomic-cp".to_string(),
            last_block_id: Some(tendermint::block::Id {
                hash: Hash::Sha256([0x99u8; 32]),
                part_set_header: tendermint::block::parts::Header::new(1, Hash::Sha256([0x88u8; 32]))?,
            }),
            last_commit_hash: Some(Hash::Sha256([0x77u8; 32])),
            last_committed_app_hash: [0x22u8; 32],
            latest_height: 5,
            validator_set: Some(cp_val_set.clone()),
            next_validator_set: Some(cp_val_set),
            next_validators_hash: Some(Hash::Sha256([0xDEu8; 32])),
        };
        std::fs::write(&cp_path, serde_json::to_vec(&cp)?)?;

        assert!(bridge.load_checkpoint(&cp_path).is_err());
        assert_eq!(bridge.last_committed_app_hash, orig_app_hash);
        assert!(bridge.last_block_id.is_none());
        assert!(bridge.last_commit_hash.is_none());
        assert_eq!(bridge.validators_hash(), orig_val_hash);
        assert_eq!(bridge.next_validators_hash, orig_next_hash);
        assert_eq!(bridge.validator_set().validators().len(), orig_val_count);

        // Also reject mismatched next_validators_hash when next_validator_set is None.
        let cp_none_mismatch = SimplexTendermintCheckpoint {
            chain_id: "penumbra-2-atomic-cp".to_string(),
            last_block_id: None,
            last_commit_hash: None,
            last_committed_app_hash: [0x33u8; 32],
            latest_height: 6,
            validator_set: Some(bridge.validator_set().clone()),
            next_validator_set: None,
            next_validators_hash: Some(Hash::Sha256([0xADu8; 32])),
        };
        std::fs::write(&cp_path, serde_json::to_vec(&cp_none_mismatch)?)?;
        assert!(bridge.load_checkpoint(&cp_path).is_err());
        assert_eq!(bridge.last_committed_app_hash, orig_app_hash);
        Ok(())
    }

    #[test]
    fn proposer_and_canonical_vote_identical_across_permutation_and_checkpoint_reload() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cp_path = dir.path().join("simplex_ibc_checkpoint.json");

        let specs: Vec<([u8; 32], u64, String)> = (0u8..4)
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[0] = i + 1;
                seed[1] = 0xA5;
                (seed, 100, format!("val-{i}"))
            })
            .collect();
        let mut permuted_specs = specs.clone();
        permuted_specs.reverse();

        let bridge_a = SimplexTendermintBridge::from_validator_keys("penumbra-2-prop-det", specs.clone())?;
        let bridge_b = SimplexTendermintBridge::from_validator_keys("penumbra-2-prop-det", permuted_specs)?;
        let mut bridge_reloaded = SimplexTendermintBridge::from_validator_keys("penumbra-2-prop-det", specs)?;

        bridge_a.save_checkpoint(&cp_path)?;
        assert!(bridge_reloaded.load_checkpoint(&cp_path)?);

        for h in [1u64, 2, 3, 4, 8, 9, 17, 48] {
            let app_hash = [h as u8; 32];
            let ts = 1_765_000_000_000 + h * 500;
            let pa = bridge_a.prepare_finalized_block(h, ts, app_hash)?;
            let pb = bridge_b.prepare_finalized_block(h, ts, app_hash)?;
            let pr = bridge_reloaded.prepare_finalized_block(h, ts, app_hash)?;

            assert_eq!(pa.header.proposer_address, pb.header.proposer_address, "height {h} permuted proposer");
            assert_eq!(pa.block_hash, pb.block_hash, "height {h} permuted block_hash");
            assert_eq!(pa.sign_bytes, pb.sign_bytes, "height {h} permuted sign_bytes");

            assert_eq!(pa.header.proposer_address, pr.header.proposer_address, "height {h} reloaded proposer");
            assert_eq!(pa.block_hash, pr.block_hash, "height {h} reloaded block_hash");
            assert_eq!(pa.sign_bytes, pr.sign_bytes, "height {h} reloaded sign_bytes");
        }
        Ok(())
    }
}
