//! Offline CometBFT Ed25519 + ICS-23 IAVL Light Client for Injective EVM Testnet
//! (`injective-888`, EVM `chain_id = 1439`).
//!
//! Zero external RPC calls inside validator consensus: anyone can submit CometBFT
//! `SignedHeader` + `ValidatorSet` transitions verified via `tendermint-light-client-verifier`
//! (`ProdVerifier`), and prove `PenumbraV2BridgeVaultV2.depositCommitments[nonce]` directly
//! against `header[proof_height + 1].app_hash` via `ics23::verify_membership`
//! (`ics23:iavl` inside `ics23:simple` store `"evm"`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use ics23::{CommitmentProof, HostFunctionsManager};
use prost::Message;
use serde::{Deserialize, Serialize};
use tendermint::block::signed_header::SignedHeader;
use tendermint::validator::Set as ValidatorSet;
use tendermint::Time;
use tendermint_light_client_verifier::options::Options;
use tendermint_light_client_verifier::types::{
    TrustThreshold, TrustedBlockState, UntrustedBlockState,
};
use tendermint_light_client_verifier::{ProdVerifier, Verdict, Verifier};
use thiserror::Error;

use crate::eth_light_client::EthRelayerPolicy;
use crate::eth_mpt::{
    compute_deposit_commitment, deposit_commitment_storage_slot, VerifiedShieldedDepositLog,
    VAULT_V2_DEPOSIT_COMMITMENTS_SLOT,
};

pub const INJECTIVE_EVM_CHAIN_ID: u64 = 1_439;
pub const INJECTIVE_COSMOS_CHAIN_ID: &str = "injective-888";
/// Injective `x/evm` KVStore prefix for contract storage (`0x02 || address(20B) || slot(32B)`).
pub const EVM_STORE_STORAGE_PREFIX: u8 = 0x02;
pub const EVM_STORE_NAME: &[u8] = b"evm";
pub const MAX_CACHED_INJ_APP_HASHES: usize = 512;
pub const INJ_TRUSTING_PERIOD_SECS: u64 = 14 * 24 * 60 * 60;

#[derive(Debug, Error)]
pub enum CometBftLcError {
    #[error("invalid chain_id: got '{got}', expected '{expected}'")]
    ChainIdMismatch { got: String, expected: String },
    #[error("CometBFT header/validator parse error: {0}")]
    Parse(String),
    #[error("CometBFT validator set hash mismatch")]
    ValidatorSetHashMismatch,
    #[error("CometBFT light-client verification rejected: {0}")]
    VerificationFailed(String),
    #[error("non-advancing height: got {got} <= trusted {trusted}")]
    NonAdvancingHeight { got: u64, trusted: u64 },
    #[error("missing verified app_hash for height {0} (need header at proof_height + 1)")]
    MissingAppHash(u64),
    #[error("invalid ICS-23 proof ops: {0}")]
    InvalidIcs23Proof(String),
    #[error("I/O error: {0}")]
    Io(String),
}

/// Wire format for a serialized CometBFT proof op returned by `/abci_query?prove=true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofOpJson {
    #[serde(rename = "type")]
    pub op_type: String,
    pub key: Vec<u8>,
    pub data: Vec<u8>,
}

/// Verify an ICS-23 two-hop proof (`ics23:iavl` -> `evm` store root -> `ics23:simple` -> `app_hash`)
/// for a single `PenumbraV2BridgeVaultV2` storage slot value.
pub fn verify_injective_evm_storage_ics23(
    app_hash: [u8; 32],
    vault: [u8; 20],
    slot: [u8; 32],
    expected_value: [u8; 32],
    proof_ops: &[ProofOpJson],
) -> Result<(), CometBftLcError> {
    if proof_ops.len() != 2 {
        return Err(CometBftLcError::InvalidIcs23Proof(format!(
            "expected exactly 2 proof ops (ics23:iavl, ics23:simple), got {}",
            proof_ops.len()
        )));
    }
    let iavl_op = &proof_ops[0];
    let simple_op = &proof_ops[1];
    if iavl_op.op_type != "ics23:iavl" || simple_op.op_type != "ics23:simple" {
        return Err(CometBftLcError::InvalidIcs23Proof(format!(
            "unexpected op types: ({}, {})",
            iavl_op.op_type, simple_op.op_type
        )));
    }
    let mut want_key = Vec::with_capacity(53);
    want_key.push(EVM_STORE_STORAGE_PREFIX);
    want_key.extend_from_slice(&vault);
    want_key.extend_from_slice(&slot);
    if iavl_op.key != want_key {
        return Err(CometBftLcError::InvalidIcs23Proof(
            "ics23:iavl key does not match 0x02 || vault || slot".into(),
        ));
    }
    if simple_op.key != EVM_STORE_NAME {
        return Err(CometBftLcError::InvalidIcs23Proof(
            "ics23:simple key does not match 'evm'".into(),
        ));
    }

    let iavl_proof = CommitmentProof::decode(iavl_op.data.as_slice())
        .map_err(|e| CometBftLcError::InvalidIcs23Proof(format!("decode iavl proof: {e}")))?;
    let simple_proof = CommitmentProof::decode(simple_op.data.as_slice())
        .map_err(|e| CometBftLcError::InvalidIcs23Proof(format!("decode simple proof: {e}")))?;

    // Extract the IAVL root (= evm store root hash) from the existence proof.
    let iavl_root = ics23::calculate_existence_root::<HostFunctionsManager>(
        match iavl_proof.proof.as_ref() {
            Some(ics23::commitment_proof::Proof::Exist(ex)) => ex,
            _ => {
                return Err(CometBftLcError::InvalidIcs23Proof(
                    "iavl proof must be an existence proof".into(),
                ));
            }
        },
    )
    .map_err(|e| CometBftLcError::InvalidIcs23Proof(format!("calculate iavl root: {e}")))?;

    let iavl_ok = ics23::verify_membership::<HostFunctionsManager>(
        &iavl_proof,
        &ics23::iavl_spec(),
        &iavl_root,
        &want_key,
        &expected_value,
    );
    if !iavl_ok {
        return Err(CometBftLcError::InvalidIcs23Proof(
            "ics23:iavl membership check failed".into(),
        ));
    }

    let simple_ok = ics23::verify_membership::<HostFunctionsManager>(
        &simple_proof,
        &ics23::tendermint_spec(),
        &app_hash.to_vec(),
        EVM_STORE_NAME,
        &iavl_root,
    );
    if !simple_ok {
        return Err(CometBftLcError::InvalidIcs23Proof(
            "ics23:simple multistore membership check failed".into(),
        ));
    }
    Ok(())
}

/// Verify a `PenumbraV2BridgeVaultV2` deposit commitment against Injective's verified `app_hash`
/// (from block `proof_height + 1`).
pub fn verify_injective_deposit_ics23(
    app_hash_next: [u8; 32],
    vault: [u8; 20],
    deposit: &VerifiedShieldedDepositLog,
    proof_ops: &[ProofOpJson],
) -> Result<[u8; 32], CometBftLcError> {
    if deposit.chain_id != INJECTIVE_EVM_CHAIN_ID {
        return Err(CometBftLcError::ChainIdMismatch {
            got: deposit.chain_id.to_string(),
            expected: INJECTIVE_EVM_CHAIN_ID.to_string(),
        });
    }
    let slot = deposit_commitment_storage_slot(deposit.nonce, VAULT_V2_DEPOSIT_COMMITMENTS_SLOT);
    let commit = compute_deposit_commitment(
        deposit.chain_id,
        deposit.token,
        deposit.sender,
        deposit.amount_raw,
        deposit.token_decimals,
        deposit.recipient_sha256,
        deposit.nonce,
    );
    verify_injective_evm_storage_ics23(app_hash_next, vault, slot, commit, proof_ops)?;
    Ok(commit)
}

/// Verify a standalone CometBFT `SignedHeader` + `ValidatorSet` (used for bootstrap and `--verify-live`).
/// Checks `chain_id`, `validators_hash`, `commit.height == header.height`, `commit.block_id.hash == header.hash()`,
/// commit validator membership, and `> 2/3` Ed25519 voting power signatures.
pub fn verify_cometbft_bootstrap(
    expected_chain_id: &str,
    signed_header: &SignedHeader,
    validators: &ValidatorSet,
) -> Result<(), CometBftLcError> {
    use tendermint_light_client_verifier::operations::{
        commit_validator::{CommitValidator, ProdCommitValidator},
        voting_power::{ProdVotingPowerCalculator, VotingPowerCalculator},
    };
    if signed_header.header.chain_id.as_str() != expected_chain_id {
        return Err(CometBftLcError::ChainIdMismatch {
            got: signed_header.header.chain_id.to_string(),
            expected: expected_chain_id.to_string(),
        });
    }
    if validators.hash() != signed_header.header.validators_hash {
        return Err(CometBftLcError::ValidatorSetHashMismatch);
    }
    if signed_header.commit.height != signed_header.header.height {
        return Err(CometBftLcError::VerificationFailed("commit height mismatch".into()));
    }
    if signed_header.commit.block_id.hash != signed_header.header.hash() {
        return Err(CometBftLcError::VerificationFailed("commit block_id hash mismatch".into()));
    }
    let cv = ProdCommitValidator::default();
    cv.validate(signed_header, validators)
        .map_err(|e| CometBftLcError::VerificationFailed(format!("commit validate: {e}")))?;
    cv.validate_full(signed_header, validators)
        .map_err(|e| CometBftLcError::VerificationFailed(format!("commit validate_full: {e}")))?;
    let vp = ProdVotingPowerCalculator::default();
    vp.check_enough_trust_and_signers(
        signed_header,
        validators,
        TrustThreshold::TWO_THIRDS,
        validators,
    )
    .map_err(|e| CometBftLcError::VerificationFailed(format!("commit Ed25519 quorum: {e}")))?;
    Ok(())
}

/// Persisted Injective CometBFT light-client store (`inj_light_client.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CometBftLightClientStore {
    pub chain_id_str: String,
    pub evm_chain_id: u64,
    #[serde(default)]
    pub bootstrapped: bool,
    #[serde(default)]
    pub trusted_height: u64,
    #[serde(default)]
    pub trusted_signed_header_json: Option<String>,
    #[serde(default)]
    pub trusted_validators_json: Option<String>,
    #[serde(default)]
    pub trusted_next_validators_json: Option<String>,
    #[serde(default)]
    pub app_hashes: BTreeMap<u64, String>,
    #[serde(default)]
    pub claimed_deposit_nonces: BTreeSet<u64>,
    #[serde(default)]
    pub recipient_hints: BTreeMap<String, String>,
    #[serde(default = "default_policy")]
    pub policy: EthRelayerPolicy,
    #[serde(default)]
    pub total_verified_headers: u64,
    #[serde(default)]
    pub total_verified_deposits: u64,
    #[serde(default)]
    pub last_paid_height: u64,
    #[serde(default)]
    pub current_budget_epoch: u64,
    #[serde(default)]
    pub epoch_spent_uum: u64,
    #[serde(default)]
    pub total_paid_uum: u64,
}

fn default_policy() -> EthRelayerPolicy {
    EthRelayerPolicy::default_for_mode(false)
}

impl Default for CometBftLightClientStore {
    fn default() -> Self {
        let mut policy = EthRelayerPolicy::default_for_mode(false);
        policy.min_slot_step = 500;
        Self {
            chain_id_str: INJECTIVE_COSMOS_CHAIN_ID.to_string(),
            evm_chain_id: INJECTIVE_EVM_CHAIN_ID,
            bootstrapped: false,
            trusted_height: 0,
            trusted_signed_header_json: None,
            trusted_validators_json: None,
            trusted_next_validators_json: None,
            app_hashes: BTreeMap::new(),
            claimed_deposit_nonces: BTreeSet::new(),
            recipient_hints: BTreeMap::new(),
            policy,
            total_verified_headers: 0,
            total_verified_deposits: 0,
            last_paid_height: 0,
            current_budget_epoch: 0,
            epoch_spent_uum: 0,
            total_paid_uum: 0,
        }
    }
}

fn parse_validators_json(validators_json: &str) -> Result<ValidatorSet, CometBftLcError> {
    let val: serde_json::Value = serde_json::from_str(validators_json)
        .map_err(|e| CometBftLcError::Parse(format!("ValidatorSet JSON: {e}")))?;
    let list_val = if val.is_array() {
        val
    } else if let Some(arr) = val.get("validators") {
        arr.clone()
    } else {
        return Err(CometBftLcError::Parse(
            "expected validator JSON array or { \"validators\": [...] }".into(),
        ));
    };
    let list: Vec<tendermint::validator::Info> = serde_json::from_value(list_val)
        .map_err(|e| CometBftLcError::Parse(format!("validator Info list: {e}")))?;
    Ok(ValidatorSet::without_proposer(list))
}

impl CometBftLightClientStore {
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn load_strict(path: &Path) -> Result<Self, CometBftLcError> {
        match std::fs::read_to_string(path) {
            Ok(s) => serde_json::from_str(&s)
                .map_err(|e| CometBftLcError::Io(format!("corrupt cometbft_light_client at {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CometBftLcError::Io(format!("read cometbft_light_client at {}: {e}", path.display()))),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), CometBftLcError> {
        use std::io::Write as _;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| CometBftLcError::Io(e.to_string()))?;
        }
        let json =
            serde_json::to_vec_pretty(self).map_err(|e| CometBftLcError::Io(e.to_string()))?;
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let res = (|| -> Result<(), CometBftLcError> {
            let mut f = std::fs::File::create(&tmp).map_err(|e| CometBftLcError::Io(e.to_string()))?;
            f.write_all(&json).map_err(|e| CometBftLcError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| CometBftLcError::Io(e.to_string()))?;
            drop(f);
            std::fs::rename(&tmp, path).map_err(|e| CometBftLcError::Io(e.to_string()))?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        res
    }

    fn record_header(
        &mut self,
        sh: &SignedHeader,
        vals: &ValidatorSet,
        next_vals: &ValidatorSet,
    ) -> Result<(), CometBftLcError> {
        let h = sh.header.height.value();
        let app_hash_bytes = sh.header.app_hash.as_bytes();
        if app_hash_bytes.len() == 32 {
            self.app_hashes.insert(h, format!("0x{}", hex::encode(app_hash_bytes)));
            while self.app_hashes.len() > MAX_CACHED_INJ_APP_HASHES {
                if let Some(&oldest) = self.app_hashes.keys().next() {
                    self.app_hashes.remove(&oldest);
                }
            }
        }
        self.trusted_height = h;
        self.trusted_signed_header_json = Some(
            serde_json::to_string(sh).map_err(|e| CometBftLcError::Parse(e.to_string()))?,
        );
        self.trusted_validators_json = Some(
            serde_json::to_string(vals).map_err(|e| CometBftLcError::Parse(e.to_string()))?,
        );
        self.trusted_next_validators_json = Some(
            serde_json::to_string(next_vals).map_err(|e| CometBftLcError::Parse(e.to_string()))?,
        );
        self.bootstrapped = true;
        self.total_verified_headers = self.total_verified_headers.saturating_add(1);
        Ok(())
    }

    fn resolve_next_validators(
        sh: &SignedHeader,
        vals: &ValidatorSet,
        next_validators_json: Option<&str>,
    ) -> Result<ValidatorSet, CometBftLcError> {
        let next_vals = match next_validators_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(nv) => parse_validators_json(nv)?,
            None => {
                if vals.hash() != sh.header.next_validators_hash {
                    return Err(CometBftLcError::ValidatorSetHashMismatch);
                }
                vals.clone()
            }
        };
        if next_vals.hash() != sh.header.next_validators_hash {
            return Err(CometBftLcError::ValidatorSetHashMismatch);
        }
        Ok(next_vals)
    }

    pub fn bootstrap_from_json(
        &mut self,
        signed_header_json: &str,
        validators_json: &str,
        next_validators_json: Option<&str>,
    ) -> Result<u64, CometBftLcError> {
        let sh: SignedHeader = serde_json::from_str(signed_header_json)
            .map_err(|e| CometBftLcError::Parse(format!("SignedHeader: {e}")))?;
        let vals = parse_validators_json(validators_json)?;
        verify_cometbft_bootstrap(&self.chain_id_str, &sh, &vals)?;
        let next_vals = Self::resolve_next_validators(&sh, &vals, next_validators_json)?;
        let h = sh.header.height.value();
        self.record_header(&sh, &vals, &next_vals)?;
        Ok(h)
    }

    pub fn apply_update_from_json(
        &mut self,
        untrusted_signed_header_json: &str,
        untrusted_validators_json: &str,
        untrusted_next_validators_json: Option<&str>,
        now_unix_secs: u64,
    ) -> Result<u64, CometBftLcError> {
        let trusted_sh_str = self
            .trusted_signed_header_json
            .as_deref()
            .ok_or_else(|| CometBftLcError::VerificationFailed("not bootstrapped".into()))?;
        let trusted_next_vals_str = self
            .trusted_next_validators_json
            .as_deref()
            .or(self.trusted_validators_json.as_deref())
            .ok_or_else(|| CometBftLcError::VerificationFailed("not bootstrapped".into()))?;
        let trusted_sh: SignedHeader = serde_json::from_str(trusted_sh_str)
            .map_err(|e| CometBftLcError::Parse(format!("trusted SignedHeader: {e}")))?;
        let trusted_next_vals = parse_validators_json(trusted_next_vals_str)?;
        let untrusted_sh: SignedHeader = serde_json::from_str(untrusted_signed_header_json)
            .map_err(|e| CometBftLcError::Parse(format!("untrusted SignedHeader: {e}")))?;
        let untrusted_vals = parse_validators_json(untrusted_validators_json)?;
        let untrusted_next_vals =
            Self::resolve_next_validators(&untrusted_sh, &untrusted_vals, untrusted_next_validators_json)?;

        let got_h = untrusted_sh.header.height.value();
        if got_h <= self.trusted_height {
            return Err(CometBftLcError::NonAdvancingHeight {
                got: got_h,
                trusted: self.trusted_height,
            });
        }
        if untrusted_sh.header.chain_id.as_str() != self.chain_id_str {
            return Err(CometBftLcError::ChainIdMismatch {
                got: untrusted_sh.header.chain_id.to_string(),
                expected: self.chain_id_str.clone(),
            });
        }
        let trusted_state = TrustedBlockState {
            chain_id: &trusted_sh.header.chain_id,
            header_time: trusted_sh.header.time,
            height: trusted_sh.header.height,
            next_validators: &trusted_next_vals,
            next_validators_hash: trusted_sh.header.next_validators_hash,
        };
        let untrusted_state = UntrustedBlockState {
            signed_header: &untrusted_sh,
            validators: &untrusted_vals,
            next_validators: Some(&untrusted_next_vals),
        };
        let opts = Options {
            trust_threshold: TrustThreshold::ONE_THIRD,
            trusting_period: Duration::from_secs(INJ_TRUSTING_PERIOD_SECS),
            clock_drift: Duration::from_secs(60),
        };
        let now = Time::from_unix_timestamp(now_unix_secs as i64, 0)
            .map_err(|_| CometBftLcError::VerificationFailed("invalid now_unix_secs timestamp".into()))?;
        let verifier = ProdVerifier::default();
        match verifier.verify_update_header(untrusted_state, trusted_state, &opts, now) {
            Verdict::Success => {
                self.record_header(&untrusted_sh, &untrusted_vals, &untrusted_next_vals)?;
                Ok(got_h)
            }
            Verdict::NotEnoughTrust(d) => Err(CometBftLcError::VerificationFailed(format!(
                "not enough trust: {d:?}"
            ))),
            Verdict::Invalid(d) => Err(CometBftLcError::VerificationFailed(format!(
                "invalid header: {d:?}"
            ))),
        }
    }

    pub fn get_app_hash(&self, height: u64) -> Option<[u8; 32]> {
        let hex_str = self.app_hashes.get(&height)?;
        let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
        let bytes = hex::decode(stripped).ok()?;
        bytes.try_into().ok()
    }

    pub fn maybe_pay_header_bounty(&mut self, epoch: u64, height: u64) -> u64 {
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        if epoch != self.current_budget_epoch {
            self.current_budget_epoch = epoch;
            self.epoch_spent_uum = 0;
        }
        if height < self.last_paid_height.saturating_add(self.policy.min_slot_step) {
            return 0;
        }
        let bounty = self.policy.header_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.last_paid_height = height;
        self.epoch_spent_uum = self.epoch_spent_uum.saturating_add(bounty);
        self.total_paid_uum = self.total_paid_uum.saturating_add(bounty);
        self.policy.community_pool_balance_uum -= bounty;
        bounty
    }

    pub fn maybe_pay_packet_bounty(&mut self, epoch: u64) -> u64 {
        if !self.policy.community_pool_spend_enabled {
            return 0;
        }
        if epoch != self.current_budget_epoch {
            self.current_budget_epoch = epoch;
            self.epoch_spent_uum = 0;
        }
        let bounty = self.policy.packet_bounty_uum;
        if bounty == 0
            || self.epoch_spent_uum.saturating_add(bounty) > self.policy.epoch_budget_uum
            || self.policy.community_pool_balance_uum < bounty
        {
            return 0;
        }
        self.epoch_spent_uum = self.epoch_spent_uum.saturating_add(bounty);
        self.total_paid_uum = self.total_paid_uum.saturating_add(bounty);
        self.policy.community_pool_balance_uum -= bounty;
        bounty
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cometbft_rejects_wrong_op_types_and_store_name() {
        let app_hash = [0x11; 32];
        let vault = [0xE2; 20];
        let slot = [0x00; 32];
        let val = [0xAA; 32];
        let bad_ops = vec![
            ProofOpJson {
                op_type: "ics23:iavl".into(),
                key: vec![0x02], // wrong length/key
                data: vec![],
            },
            ProofOpJson {
                op_type: "ics23:simple".into(),
                key: b"bank".to_vec(),
                data: vec![],
            },
        ];
        assert!(verify_injective_evm_storage_ics23(app_hash, vault, slot, val, &bad_ops).is_err());
        assert!(verify_injective_evm_storage_ics23(app_hash, vault, slot, val, &[]).is_err());
    }

    #[test]
    fn cometbft_bounty_anti_drain() {
        let mut store = CometBftLightClientStore::default();
        assert_eq!(store.maybe_pay_header_bounty(10, 100), 0); // < min_slot_step 500
        assert_eq!(store.maybe_pay_header_bounty(10, 500), 2_000_000);
        assert_eq!(store.maybe_pay_header_bounty(10, 600), 0); // step 100 < 500
        assert_eq!(store.maybe_pay_header_bounty(10, 1000), 2_000_000);
        assert_eq!(store.total_paid_uum, 4_000_000);
    }
}
