//! brinance: THE SEAM between a counterparty commitment path and the EVM storage slot it lives
//! in. Everything that maps an IBC path (as the `LightClient` trait receives it: counterparty
//! merkle prefix already applied) to a storage slot and expected storage word is here, and
//! only here. The MPT/account/storage verification itself stays in `client_bnb`.
//!
//! Two layouts:
//!
//! - [`CounterpartyPath::YuiV1`]: classic IBC against yui-ibc-solidity (frozen I4 v1). The path
//!   is `[b"ibc", <ICS-24 v1 path string>]` (the connection's counterparty `MerklePrefix`, then
//!   the path); slot `keccak256(abi.encode(keccak256(path), COMMITMENTS_SLOT))`, word
//!   `keccak256(value)`. Delegates to `client_bnb::membership::{verify_membership,
//!   verify_non_membership}` unchanged.
//! - [`CounterpartyPath::EurekaV2`]: IBC v2 against a solidity-ibc-eureka v3.0.2 `ICS26Router`
//!   (plan step 2, I4 v2, owned by the client-bnb-rs agent). The path is
//!   `build_merkle_path(counterparty_merkle_prefix, clientId ‖ 0x0{1,2,3} ‖ u64_be(seq))`.
//!   **Not implemented: fails closed.** Fill in [`verify_eureka_v2`] (slot from
//!   `IBCStoreUpgradeable` ERC-7201 storage `commitments[keccak256(path)]`, word = the 32-byte
//!   commitment itself, not its keccak) once client-bnb exposes it.
//!
//! Classification is by shape: an ICS-24 v1 path starts with one of [`V1_ROOTS`] (`word/`).
//! A v2 key starts with a client identifier, which cannot contain `/`, followed by a 0x01..0x03
//! separator, so a v2 key never looks like a v1 path. (A v2 counterparty that registered a
//! merkle prefix whose last element is itself a v1 root such as `commitments/` would be read
//! as v1; that only affects the client its own creator paired in the same transaction.)

use anyhow::Result;

use super::{bnb_err, BnbClientState, BnbConsensusState, BnbMembershipProof};

/// Commitment prefix yui-ibc-solidity reports for its store. It is not part of the I4 v1 slot;
/// a v1 path under any other prefix is rejected (fail closed).
/// UNVERIFIED: yui v0.3.40 `getCommitmentPrefix()` returns `"ibc"` (Agent 3 to confirm).
pub const YUI_COMMITMENT_PREFIX: &[u8] = b"ibc";

/// First segments of ICS-24 v1 paths.
pub const V1_ROOTS: &[&str] = &[
    "commitments/",
    "acks/",
    "receipts/",
    "nextSequenceRecv/",
    "nextSequenceSend/",
    "nextSequenceAck/",
    "connections/",
    "channelEnds/",
    "clients/",
];

/// A counterparty path, resolved to the commitment layout it is proven under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CounterpartyPath {
    /// Classic IBC, yui-ibc-solidity I4 v1: the bare ICS-24 path.
    YuiV1(Vec<u8>),
    /// IBC v2, Eureka `ICS26Router`: the full merkle path as given.
    EurekaV2(Vec<Vec<u8>>),
}

impl CounterpartyPath {
    /// Human-readable form for error context.
    pub fn display(&self) -> String {
        match self {
            CounterpartyPath::YuiV1(p) => String::from_utf8_lossy(p).into_owned(),
            CounterpartyPath::EurekaV2(p) => {
                p.iter().map(hex::encode).collect::<Vec<_>>().join("/")
            }
        }
    }
}

fn is_v1_path(p: &[u8]) -> bool {
    std::str::from_utf8(p).map_or(false, |s| V1_ROOTS.iter().any(|r| s.starts_with(r)))
}

/// Resolve a prefixed merkle path. Fails only for a v1 path under a prefix other than yui's.
pub fn resolve(path: &[Vec<u8>]) -> Result<CounterpartyPath> {
    match path {
        [prefix, p] if is_v1_path(p) => {
            anyhow::ensure!(
                prefix.as_slice() == YUI_COMMITMENT_PREFIX,
                "counterparty commitment prefix must be {:?}, got {:?}",
                String::from_utf8_lossy(YUI_COMMITMENT_PREFIX),
                String::from_utf8_lossy(prefix)
            );
            Ok(CounterpartyPath::YuiV1(p.clone()))
        }
        _ => Ok(CounterpartyPath::EurekaV2(path.to_vec())),
    }
}

/// What a proof must show at the resolved path.
pub enum Expected<'a> {
    /// The counterparty committed `value` (the commitment bytes Penumbra computes).
    Member(&'a [u8]),
    /// Nothing is stored.
    Absent,
}

/// Verify `mp` against `cons` (the BNB consensus state at the proof height) for `path`.
pub fn verify(
    cs: &BnbClientState,
    cons: &BnbConsensusState,
    mp: &BnbMembershipProof,
    path: &CounterpartyPath,
    expected: Expected<'_>,
) -> Result<()> {
    match path {
        CounterpartyPath::YuiV1(p) => match expected {
            Expected::Member(value) => {
                client_bnb::membership::verify_membership(cs, cons, mp, p, value)
            }
            Expected::Absent => client_bnb::membership::verify_non_membership(cs, cons, mp, p),
        }
        .map_err(bnb_err),
        CounterpartyPath::EurekaV2(p) => verify_eureka_v2(cs, cons, mp, p, expected),
    }
}

/// IBC v2 (Eureka) membership. Plan step 2 replaces this body.
pub fn verify_eureka_v2(
    _cs: &BnbClientState,
    _cons: &BnbConsensusState,
    _mp: &BnbMembershipProof,
    _path: &[Vec<u8>],
    _expected: Expected<'_>,
) -> Result<()> {
    anyhow::bail!(
        "BNB client: the Eureka (IBC v2) commitment layout is not implemented yet (plan step 2); \
         v2 proofs against a BNB client are rejected"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_paths_resolve_to_yui() {
        let p = b"commitments/ports/transfer/channels/channel-0/sequences/1".to_vec();
        assert_eq!(
            resolve(&[b"ibc".to_vec(), p.clone()]).unwrap(),
            CounterpartyPath::YuiV1(p)
        );
    }

    #[test]
    fn v1_path_under_another_prefix_is_rejected() {
        let p = b"connections/connection-0".to_vec();
        let err = resolve(&[b"xyz".to_vec(), p]).unwrap_err();
        assert!(format!("{err:#}").contains("prefix"), "{err:#}");
    }

    #[test]
    fn v2_keys_resolve_to_eureka() {
        // sequence 47 puts a b'/' into the key; still v2.
        let key = crate::v2::commitment::packet_commitment_key("client-0", 47);
        let path = crate::v2::commitment::build_merkle_path(&[b"ibc".to_vec()], &key).unwrap();
        assert!(matches!(
            resolve(&path).unwrap(),
            CounterpartyPath::EurekaV2(_)
        ));
        let path =
            crate::v2::commitment::build_merkle_path(&[b"ibc".to_vec(), Vec::new()], &key).unwrap();
        assert!(matches!(
            resolve(&path).unwrap(),
            CounterpartyPath::EurekaV2(_)
        ));
    }
}
