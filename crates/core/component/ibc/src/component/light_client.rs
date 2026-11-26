//! Light client abstraction.
//!
//! Client and consensus states are stored on disk as protobuf `Any`
//! (`TendermintClientState: DomainType<Proto = Any>`), so the kind of a
//! client is read from the type URL of its stored client state without
//! touching the Tendermint decode path. Clients are compiled into `pd` and
//! dispatched with a `match` on [`LightClientKind`]: async methods generic
//! over the state are not object-safe, and the design (`docs/design/ibc-v2.md`
//! §1) wants no runtime VM.
//!
//! Two kinds are compiled in: ICS-07 Tendermint ([`TendermintLightClient`])
//! and brinance's BNB Chain Parlia client `xx-bnbchain`
//! ([`crate::component::bnb::BnbLightClient`]). The client lifecycle
//! handlers (`UpdateClient`, `SubmitMisbehaviour`), client status, and IBC v2
//! proof verification dispatch through [`Dispatch`]. The classic connection
//! and channel handlers keep their Tendermint code unchanged and add one BNB
//! arm each, which calls the same `BnbLightClient` trait methods, so a BNB
//! client verifies proofs the same way on the classic and the v2 path.

use anyhow::{Context, Result};
use async_trait::async_trait;
use cnidarium::StateRead;
use ibc_proto::google::protobuf::Any;
use ibc_types::{
    core::{
        client::{ClientId, ClientType, Height},
        commitment::MerkleProof,
    },
    lightclients::tendermint::{
        client_state::{ClientState as TendermintClientState, TENDERMINT_CLIENT_STATE_TYPE_URL},
        consensus_state::ConsensusState as TendermintConsensusState,
        header::TENDERMINT_HEADER_TYPE_URL,
        misbehaviour::TENDERMINT_MISBEHAVIOUR_TYPE_URL,
        TENDERMINT_CLIENT_TYPE,
    },
    path::ClientStatePath,
};
use penumbra_sdk_proto::StateReadProto as _;
use tendermint::Time;

use crate::{
    component::{
        bnb::{
            BnbLightClient, BNB_CLIENT_STATE_TYPE_URL, BNB_CLIENT_TYPE, BNB_HEADER_TYPE_URL,
            BNB_MISBEHAVIOUR_TYPE_URL,
        },
        client::{ClientStatus, Ics2ClientExt as _, StateReadExt as _},
        ics02_validation,
        msg_handler::{verify_tendermint_misbehaviour, verify_tendermint_update},
        v2::proof::{verify_membership_raw, verify_non_membership_raw},
        HostInterface,
    },
    prefix::MerklePrefixExt as _,
    IBC_COMMITMENT_PREFIX,
};

/// The light client implementations compiled into `pd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LightClientKind {
    Tendermint,
    /// brinance BNB Chain (Parlia + fast finality), client type `xx-bnbchain`.
    Bnb,
}

impl LightClientKind {
    /// Resolve a kind from a client state type URL.
    /// Every compiled-in kind. This is also the set of client types IBC v2
    /// accepts (`RegisterCounterparty` and the v2 packet handlers dispatch
    /// through it); there is no separate allow-list.
    pub const ALL: [LightClientKind; 2] = [LightClientKind::Tendermint, LightClientKind::Bnb];

    pub fn from_client_state_type_url(type_url: &str) -> Result<Self> {
        match type_url {
            TENDERMINT_CLIENT_STATE_TYPE_URL => Ok(LightClientKind::Tendermint),
            BNB_CLIENT_STATE_TYPE_URL => Ok(LightClientKind::Bnb),
            _ => anyhow::bail!("unsupported light client type {type_url:?}"),
        }
    }

    /// The kind a client message (`MsgUpdateClient.client_message`) is for.
    pub fn from_header_type_url(type_url: &str) -> Result<Self> {
        match type_url {
            TENDERMINT_HEADER_TYPE_URL => Ok(LightClientKind::Tendermint),
            BNB_HEADER_TYPE_URL => Ok(LightClientKind::Bnb),
            _ => anyhow::bail!("unsupported client message type {type_url:?}"),
        }
    }

    /// The kind a `MsgSubmitMisbehaviour.misbehaviour` is for.
    pub fn from_misbehaviour_type_url(type_url: &str) -> Result<Self> {
        match type_url {
            TENDERMINT_MISBEHAVIOUR_TYPE_URL => Ok(LightClientKind::Tendermint),
            BNB_MISBEHAVIOUR_TYPE_URL => Ok(LightClientKind::Bnb),
            _ => anyhow::bail!("unsupported misbehaviour type {type_url:?}"),
        }
    }

    /// Resolve a kind from an ICS-02 client type string.
    pub fn from_client_type(client_type: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|k| k.client_type().as_str() == client_type)
            .with_context(|| format!("unsupported client type {client_type:?}"))
    }

    /// The ICS-02 client type string (`07-tendermint`, ...).
    pub fn client_type(self) -> ClientType {
        match self {
            LightClientKind::Tendermint => ClientType::new(TENDERMINT_CLIENT_TYPE.to_string()),
            LightClientKind::Bnb => ClientType::new(BNB_CLIENT_TYPE.to_string()),
        }
    }
}

/// The outcome of verifying a client update.
#[derive(Debug, Clone)]
pub struct VerifiedUpdate {
    /// Height the new consensus state is stored at.
    pub height: Height,
    /// The next client state (possibly frozen on equivocation), as stored.
    pub client_state: Any,
    /// The verified consensus state, as stored.
    pub consensus_state: Any,
    /// The header bytes to publish in the `UpdateClient` event.
    pub header_bytes: Vec<u8>,
}

/// What a verified client message does to the stored client.
#[derive(Debug, Clone)]
pub enum UpdateOutcome {
    /// Store the next client and consensus states.
    Update(VerifiedUpdate),
    /// The verified consensus state is already stored, unchanged: no-op.
    Duplicate,
    /// The verified header conflicts with stored state (equivocation at a
    /// stored height, or non-monotonic time): store this frozen client state
    /// and no consensus state. The handler emits `ClientMisbehaviour`.
    Freeze { client_state: Any },
}

/// One light client implementation. All methods read the client's stored
/// client and consensus states through `state`.
#[async_trait]
pub trait LightClient {
    const KIND: LightClientKind;

    /// Verify `client_message` (a header) against the stored state and
    /// return what to store. Must not write.
    async fn verify_header<S: StateRead, HI: HostInterface>(
        state: &S,
        client_id: &ClientId,
        client_message: Any,
    ) -> Result<UpdateOutcome>;

    /// Verify `misbehaviour` and return the frozen client state to store.
    async fn check_misbehaviour<S: StateRead, HI: HostInterface>(
        state: &S,
        client_id: &ClientId,
        misbehaviour: Any,
    ) -> Result<Any>;

    /// Active, frozen or expired at `now`.
    async fn status<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        now: Time,
    ) -> Result<ClientStatus>;

    /// Membership of `value` at `path` (counterparty prefix already applied)
    /// under the consensus state at `height`.
    async fn verify_membership<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
        proof: &MerkleProof,
        path: &[Vec<u8>],
        value: &[u8],
    ) -> Result<()>;

    async fn verify_non_membership<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
        proof: &MerkleProof,
        path: &[Vec<u8>],
    ) -> Result<()>;

    /// Timestamp of the consensus state at `height`.
    async fn consensus_timestamp<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
    ) -> Result<Time>;

    /// Latest height of the client (the height of its latest consensus state).
    async fn latest_height<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
    ) -> Result<Height>;
}

/// Read the kind of a stored client from its client state type URL.
#[async_trait]
pub trait ClientKindRead: StateRead {
    async fn client_kind(&self, client_id: &ClientId) -> Result<LightClientKind> {
        let any = self.get_client_state_any(client_id).await?;
        LightClientKind::from_client_state_type_url(&any.type_url)
    }

    /// The stored client state as `Any`, whatever its kind.
    async fn get_client_state_any(&self, client_id: &ClientId) -> Result<Any> {
        self.get_proto::<Any>(
            &IBC_COMMITMENT_PREFIX.apply_string(ClientStatePath(client_id.clone()).to_string()),
        )
        .await?
        .with_context(|| format!("could not find client state for {client_id}"))
    }
}

impl<T: StateRead + ?Sized> ClientKindRead for T {}

/// ICS-07 Tendermint, backed by the existing verification code.
pub struct TendermintLightClient;

#[async_trait]
impl LightClient for TendermintLightClient {
    const KIND: LightClientKind = LightClientKind::Tendermint;

    async fn verify_header<S: StateRead, HI: HostInterface>(
        state: &S,
        client_id: &ClientId,
        client_message: Any,
    ) -> Result<UpdateOutcome> {
        let untrusted_header = ics02_validation::get_tendermint_header(client_message)?;
        let trusted_header =
            verify_tendermint_update::<&S, HI>(state, client_id, untrusted_header).await?;
        let client_state = state.get_client_state(client_id).await?;
        let (next_client_state, next_consensus_state) = state
            .next_tendermint_state(client_id.clone(), client_state, trusted_header.clone())
            .await;
        // `next_tendermint_state` freezes on equivocation and the handler
        // still stores the consensus state (upstream behaviour, unchanged).
        Ok(UpdateOutcome::Update(VerifiedUpdate {
            height: trusted_header.height(),
            client_state: next_client_state.into(),
            consensus_state: next_consensus_state.into(),
            header_bytes:
                <ibc_types::lightclients::tendermint::header::Header as ibc_proto::Protobuf<
                    ibc_proto::ibc::lightclients::tendermint::v1::Header,
                >>::encode_vec(trusted_header),
        }))
    }

    async fn check_misbehaviour<S: StateRead, HI: HostInterface>(
        state: &S,
        client_id: &ClientId,
        misbehaviour: Any,
    ) -> Result<Any> {
        let untrusted_misbehaviour = ics02_validation::get_tendermint_misbehavior(misbehaviour)?;
        let frozen: TendermintClientState =
            verify_tendermint_misbehaviour::<&S, HI>(state, client_id, &untrusted_misbehaviour)
                .await?;
        Ok(frozen.into())
    }

    async fn status<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        now: Time,
    ) -> Result<ClientStatus> {
        let client_state = state.get_client_state(client_id).await?;
        if client_state.is_frozen() {
            return Ok(ClientStatus::Frozen);
        }
        let latest: TendermintConsensusState = state
            .get_verified_consensus_state(&client_state.latest_height(), client_id)
            .await?;
        // A consensus state may be up to the clock drift ahead of host time; that is no time
        // elapsed, not an error (ibc-go: expired iff now >= timestamp + trusting period).
        let elapsed = now
            .duration_since(latest.timestamp)
            .unwrap_or(std::time::Duration::ZERO);
        if client_state.expired(elapsed) {
            return Ok(ClientStatus::Expired);
        }
        Ok(ClientStatus::Active)
    }

    async fn verify_membership<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
        proof: &MerkleProof,
        path: &[Vec<u8>],
        value: &[u8],
    ) -> Result<()> {
        let client_state = state.get_client_state(client_id).await?;
        anyhow::ensure!(!client_state.is_frozen(), "client {client_id} is frozen");
        client_state.verify_height(*height)?;
        let consensus_state = state
            .get_verified_consensus_state(height, client_id)
            .await
            .with_context(|| format!("no consensus state for {client_id} at {height}"))?;
        verify_membership_raw(
            proof,
            &client_state.proof_specs,
            &consensus_state.root.hash,
            path,
            value,
        )
    }

    async fn verify_non_membership<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
        proof: &MerkleProof,
        path: &[Vec<u8>],
    ) -> Result<()> {
        let client_state = state.get_client_state(client_id).await?;
        anyhow::ensure!(!client_state.is_frozen(), "client {client_id} is frozen");
        client_state.verify_height(*height)?;
        let consensus_state = state
            .get_verified_consensus_state(height, client_id)
            .await
            .with_context(|| format!("no consensus state for {client_id} at {height}"))?;
        verify_non_membership_raw(
            proof,
            &client_state.proof_specs,
            &consensus_state.root.hash,
            path,
        )
    }

    async fn consensus_timestamp<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
    ) -> Result<Time> {
        let consensus_state = state
            .get_verified_consensus_state(height, client_id)
            .await
            .with_context(|| format!("no consensus state for {client_id} at {height}"))?;
        Ok(consensus_state.timestamp)
    }

    async fn latest_height<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
    ) -> Result<Height> {
        Ok(state.get_client_state(client_id).await?.latest_height())
    }
}

/// brinance: IBC parameter `allowed_client_types` (ibc-go `AllowedClients`): a client of a kind
/// not listed cannot be created, updated or used for proofs, and reports `Unauthorized`.
pub async fn client_kind_allowed<S: StateRead + ?Sized>(
    state: &S,
    kind: LightClientKind,
) -> Result<bool> {
    use crate::component::view::StateReadExt as _;
    Ok(state
        .get_ibc_params()
        .await?
        .is_client_type_allowed(kind.client_type().as_str()))
}

/// [`client_kind_allowed`] as an error.
pub async fn ensure_client_kind_allowed<S: StateRead + ?Sized>(
    state: &S,
    kind: LightClientKind,
) -> Result<()> {
    anyhow::ensure!(
        client_kind_allowed(state, kind).await?,
        "client type {} is not allowed (IBC parameter allowed_client_types): unauthorized",
        kind.client_type()
    );
    Ok(())
}

/// audit M-1: the `allowed_client_types` gate for a stored client, by id. Every proof checked
/// against a client goes through it, on the classic (channel/connection) path as on the IBC v2
/// path, and so does the classic send check (through [`Dispatch::status`]): a client
/// governance has disallowed (`ClientStatus::Unauthorized`) verifies nothing.
///
/// audit I-6, deliberately kept (as ibc-go): this includes acks and timeouts, i.e. refunds of
/// packets already in flight over that client type. Allowing those while the type is
/// disallowed would defeat the emergency stop: a forged timeout or error ack through a client
/// governance no longer trusts refunds escrow for a packet the counterparty did receive.
/// Re-allowing the type restores acks and timeouts (client recovery revives a client that
/// expired meanwhile). `allowed_client_types` cannot be empty (`check_valid`); stopping all of
/// IBC is `ibc_enabled = false`.
pub async fn ensure_client_allowed<S: StateRead + ?Sized>(
    state: &S,
    client_id: &ClientId,
) -> Result<()> {
    let kind = state.client_kind(client_id).await?;
    ensure_client_kind_allowed(state, kind)
        .await
        .with_context(|| format!("client {client_id}"))
}

/// audit L-2: as in ibc-go (`VerifyMembership` requires `Active`), an IBC v2 proof is only
/// checked against an Active client: not frozen, not expired, and of an allowed type. A
/// client that expired with packets in flight is revived by client recovery
/// (`ClientRecoveryExt`), after which acks and timeouts go through again.
pub async fn ensure_client_active<S: StateRead + ?Sized>(
    state: &S,
    client_id: &ClientId,
    now: Time,
) -> Result<()> {
    match Dispatch::status(state, client_id, now).await? {
        ClientStatus::Active => Ok(()),
        status => anyhow::bail!("client {client_id} is {status}"),
    }
}

/// Dispatch on the stored client's kind. Every method reads the kind from
/// the stored client state, so a message can only reach the implementation
/// of the client it targets; each implementation rejects foreign message
/// types by type URL.
pub struct Dispatch;

impl Dispatch {
    pub async fn verify_header<S: StateRead, HI: HostInterface>(
        state: &S,
        client_id: &ClientId,
        client_message: Any,
    ) -> Result<(LightClientKind, UpdateOutcome)> {
        let kind = state.client_kind(client_id).await?;
        let outcome = match kind {
            LightClientKind::Tendermint => {
                TendermintLightClient::verify_header::<S, HI>(state, client_id, client_message)
                    .await
            }
            LightClientKind::Bnb => {
                BnbLightClient::verify_header::<S, HI>(state, client_id, client_message).await
            }
        }?;
        Ok((kind, outcome))
    }

    pub async fn check_misbehaviour<S: StateRead, HI: HostInterface>(
        state: &S,
        client_id: &ClientId,
        misbehaviour: Any,
    ) -> Result<(LightClientKind, Any)> {
        let kind = state.client_kind(client_id).await?;
        let frozen = match kind {
            LightClientKind::Tendermint => {
                TendermintLightClient::check_misbehaviour::<S, HI>(state, client_id, misbehaviour)
                    .await
            }
            LightClientKind::Bnb => {
                BnbLightClient::check_misbehaviour::<S, HI>(state, client_id, misbehaviour).await
            }
        }?;
        Ok((kind, frozen))
    }

    pub async fn status<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        now: Time,
    ) -> Result<ClientStatus> {
        let kind = state.client_kind(client_id).await?;
        if !client_kind_allowed(state, kind).await? {
            return Ok(ClientStatus::Unauthorized);
        }
        match kind {
            LightClientKind::Tendermint => {
                TendermintLightClient::status(state, client_id, now).await
            }
            LightClientKind::Bnb => BnbLightClient::status(state, client_id, now).await,
        }
    }

    pub async fn verify_membership<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
        proof: &MerkleProof,
        path: &[Vec<u8>],
        value: &[u8],
    ) -> Result<()> {
        let kind = state.client_kind(client_id).await?;
        ensure_client_kind_allowed(state, kind).await?;
        match kind {
            LightClientKind::Tendermint => {
                TendermintLightClient::verify_membership(
                    state, client_id, height, proof, path, value,
                )
                .await
            }
            LightClientKind::Bnb => {
                BnbLightClient::verify_membership(state, client_id, height, proof, path, value)
                    .await
            }
        }
    }

    pub async fn verify_non_membership<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
        proof: &MerkleProof,
        path: &[Vec<u8>],
    ) -> Result<()> {
        let kind = state.client_kind(client_id).await?;
        ensure_client_kind_allowed(state, kind).await?;
        match kind {
            LightClientKind::Tendermint => {
                TendermintLightClient::verify_non_membership(state, client_id, height, proof, path)
                    .await
            }
            LightClientKind::Bnb => {
                BnbLightClient::verify_non_membership(state, client_id, height, proof, path).await
            }
        }
    }

    pub async fn consensus_timestamp<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
        height: &Height,
    ) -> Result<Time> {
        match state.client_kind(client_id).await? {
            LightClientKind::Tendermint => {
                TendermintLightClient::consensus_timestamp(state, client_id, height).await
            }
            LightClientKind::Bnb => {
                BnbLightClient::consensus_timestamp(state, client_id, height).await
            }
        }
    }

    pub async fn latest_height<S: StateRead + ?Sized>(
        state: &S,
        client_id: &ClientId,
    ) -> Result<Height> {
        match state.client_kind(client_id).await? {
            LightClientKind::Tendermint => {
                TendermintLightClient::latest_height(state, client_id).await
            }
            LightClientKind::Bnb => BnbLightClient::latest_height(state, client_id).await,
        }
    }
}
