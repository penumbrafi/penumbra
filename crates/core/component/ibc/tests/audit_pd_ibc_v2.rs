//! AUDIT PoCs (pd-ibc-v2): consensus findings in the IBC component. Each PoC failed before its
//! fix and is kept as a regression test of the fixed behaviour.
//!
//! - `audit_m1_*`: `allowed_client_types` is not enforced on the classic (channel) path. A BNB
//!   client that governance has de-authorized (status `Unauthorized`) still verifies classic
//!   packet proofs, so inbound ICS-20 over a BNB channel keeps minting.
//! - `audit_h1_*`: `IBCParameters::try_from` rejects the IBC parameters stored by any chain that
//!   predates the two new fields (`max_timeout_delta_secs == 0` on decode), with no migration.
//!
//! Harness copied from `bnb_client.rs` (same handlers, same `StateDelta`, same Chapel data).

mod bnb_support;

use anyhow::Result;
use async_trait::async_trait;
use bnb_support::*;
use cnidarium::{ArcStateDeltaExt, StateDelta, StateRead, StateWrite};
use ibc_types::core::channel::{
    channel::{Order, State as ChannelState},
    msgs::{
        MsgAcknowledgement, MsgChannelCloseConfirm, MsgChannelCloseInit, MsgChannelOpenAck,
        MsgChannelOpenConfirm, MsgChannelOpenInit, MsgChannelOpenTry, MsgRecvPacket, MsgTimeout,
    },
    packet::Sequence,
    ChannelEnd, ChannelId, Counterparty as ChanCounterparty, Packet, PortId, TimeoutHeight,
    Version as ChannelVersion,
};
use ibc_types::core::client::{msgs::MsgCreateClient, ClientId};
use ibc_types::core::commitment::MerklePrefix;
use ibc_types::core::connection::{
    ConnectionEnd, ConnectionId, Counterparty as ConnCounterparty, State as ConnectionState,
    Version as ConnectionVersion,
};
use ibc_types::timestamp::Timestamp;
use penumbra_sdk_ibc::component::app_handler::{AppHandler, AppHandlerCheck, AppHandlerExecute};
use penumbra_sdk_ibc::component::bnb::{self, BnbStateReadExt as _, BnbStateWriteExt as _};
use penumbra_sdk_ibc::component::{
    ChannelStateReadExt as _, ChannelStateWriteExt as _, ClientStateReadExt as _, ClientStatus,
    ConnectionStateWriteExt as _, HostInterface,
};
use penumbra_sdk_ibc::{IbcRelay, IbcRelayWithHandlers, StateReadExt as _, StateWriteExt as _};
use penumbra_sdk_sct::component::clock::{EpochManager as _, EpochRead as _};
use penumbra_sdk_sct::epoch::Epoch;
use sha2::{Digest, Sha256};
use std::sync::Arc;

struct MockHost;

#[async_trait]
impl HostInterface for MockHost {
    async fn get_chain_id<S: StateRead>(_state: S) -> Result<String> {
        Ok("penumbra-testnet-brinance-1".to_string())
    }
    async fn get_revision_number<S: StateRead>(_state: S) -> Result<u64> {
        Ok(1)
    }
    async fn get_block_height<S: StateRead>(state: S) -> Result<u64> {
        state.get_block_height().await
    }
    async fn get_block_timestamp<S: StateRead>(state: S) -> Result<tendermint::Time> {
        state.get_current_block_timestamp().await
    }
}

struct MockApp;

#[async_trait]
impl AppHandlerCheck for MockApp {
    async fn chan_open_init_check<S: StateRead>(_: S, _: &MsgChannelOpenInit) -> Result<()> {
        Ok(())
    }
    async fn chan_open_try_check<S: StateRead>(_: S, _: &MsgChannelOpenTry) -> Result<()> {
        Ok(())
    }
    async fn chan_open_ack_check<S: StateRead>(_: S, _: &MsgChannelOpenAck) -> Result<()> {
        Ok(())
    }
    async fn chan_open_confirm_check<S: StateRead>(_: S, _: &MsgChannelOpenConfirm) -> Result<()> {
        Ok(())
    }
    async fn chan_close_confirm_check<S: StateRead>(
        _: S,
        _: &MsgChannelCloseConfirm,
    ) -> Result<()> {
        Ok(())
    }
    async fn chan_close_init_check<S: StateRead>(_: S, _: &MsgChannelCloseInit) -> Result<()> {
        Ok(())
    }
    async fn recv_packet_check<S: StateRead>(_: S, _: &MsgRecvPacket) -> Result<()> {
        Ok(())
    }
    async fn timeout_packet_check<S: StateRead>(_: S, _: &MsgTimeout) -> Result<()> {
        Ok(())
    }
    async fn acknowledge_packet_check<S: StateRead>(_: S, _: &MsgAcknowledgement) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl AppHandlerExecute for MockApp {
    async fn chan_open_init_execute<S: StateWrite>(_: S, _: &MsgChannelOpenInit) {}
    async fn chan_open_try_execute<S: StateWrite>(_: S, _: &MsgChannelOpenTry) {}
    async fn chan_open_ack_execute<S: StateWrite>(_: S, _: &MsgChannelOpenAck) {}
    async fn chan_open_confirm_execute<S: StateWrite>(_: S, _: &MsgChannelOpenConfirm) {}
    async fn chan_close_confirm_execute<S: StateWrite>(_: S, _: &MsgChannelCloseConfirm) {}
    async fn chan_close_init_execute<S: StateWrite>(_: S, _: &MsgChannelCloseInit) {}
    async fn recv_packet_execute<S: StateWrite>(_: S, _: &MsgRecvPacket) -> Result<()> {
        Ok(())
    }
    async fn timeout_packet_execute<S: StateWrite>(_: S, _: &MsgTimeout) -> Result<()> {
        Ok(())
    }
    async fn acknowledge_packet_execute<S: StateWrite>(_: S, _: &MsgAcknowledgement) -> Result<()> {
        Ok(())
    }
}

/// No IBC v2 application: v2 packets are acknowledged with the universal error ack.
#[async_trait]
impl penumbra_sdk_ibc::component::v2::AppHandlerV2 for MockApp {
    fn handles_port_v2(_port: &str) -> bool {
        false
    }
    async fn recv_payload_v2<S: StateWrite>(
        _: S,
        _: &penumbra_sdk_ibc::v2::Packet,
        _: &penumbra_sdk_ibc::v2::Payload,
    ) -> Result<Vec<u8>> {
        anyhow::bail!("no v2 application")
    }
    async fn acknowledge_payload_v2<S: StateWrite>(
        _: S,
        _: &penumbra_sdk_ibc::v2::Packet,
        _: &penumbra_sdk_ibc::v2::Payload,
        _: &[u8],
    ) -> Result<()> {
        Ok(())
    }
    async fn timeout_payload_v2<S: StateWrite>(
        _: S,
        _: &penumbra_sdk_ibc::v2::Packet,
        _: &penumbra_sdk_ibc::v2::Payload,
    ) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl AppHandler for MockApp {}

type State = Arc<StateDelta<()>>;

fn tm_time(ms: u64) -> tendermint::Time {
    tendermint::Time::from_unix_timestamp((ms / 1000) as i64, ((ms % 1000) * 1_000_000) as u32)
        .unwrap()
}

fn new_state(now_ms: u64) -> State {
    let mut state = Arc::new(StateDelta::new(()));
    let mut tx = state.try_begin_transaction().unwrap();
    tx.put_block_height(10);
    tx.put_block_timestamp(10, tm_time(now_ms));
    tx.put_epoch_by_height(
        10,
        Epoch {
            index: 0,
            start_height: 0,
        },
    );
    tx.put_ibc_params(penumbra_sdk_ibc::params::IBCParameters::default());
    tx.apply();
    state
}

async fn exec(state: &mut State, relay: IbcRelay) -> Result<()> {
    let a = IbcRelayWithHandlers::<MockApp, MockHost>::new(relay);
    a.check_stateless(()).await?;
    a.check_historical(state.clone()).await?;
    let mut tx = state.try_begin_transaction().unwrap();
    a.check_and_execute(&mut tx).await?;
    tx.apply();
    Ok(())
}

const HANDLER: [u8; 20] = [0x42; 20];
const SYN_HEIGHT: u64 = TRUSTED - 1;

fn client0() -> ClientId {
    ClientId::new(bnb::LightClientKind::Bnb.client_type(), 0).unwrap()
}

/// Client (real Chapel bootstrap), connection-0 and channel-0 (unordered, transfer).
async fn packet_setup(state: &mut State, c: &Chapel) -> Result<ClientId> {
    exec(
        state,
        IbcRelay::CreateClient(MsgCreateClient {
            client_state: bnb::to_any(bnb::BNB_CLIENT_STATE_TYPE_URL, &c.client_state(HANDLER)),
            consensus_state: bnb::to_any(
                bnb::BNB_CONSENSUS_STATE_TYPE_URL,
                &c.bootstrap_consensus_state(),
            ),
            signer: "relayer".to_string(),
        }),
    )
    .await?;
    let id = client0();
    let mut tx = state.try_begin_transaction().unwrap();
    tx.put_new_connection(
        &ConnectionId::new(0),
        ConnectionEnd {
            state: ConnectionState::Open,
            client_id: id.clone(),
            counterparty: ConnCounterparty {
                client_id: "xx-penumbra-0".parse().unwrap(),
                connection_id: Some(ConnectionId::new(0)),
                prefix: MerklePrefix {
                    key_prefix: b"ibc".to_vec(),
                },
            },
            versions: vec![ConnectionVersion::default()],
            delay_period: std::time::Duration::from_secs(0),
        },
    )
    .await?;
    tx.put_channel(
        &ChannelId::new(0),
        &PortId::transfer(),
        ChannelEnd {
            state: ChannelState::Open,
            ordering: Order::Unordered,
            remote: ChanCounterparty::new(PortId::transfer(), Some(ChannelId::new(0))),
            connection_hops: vec![ConnectionId::new(0)],
            version: ChannelVersion::new("ics20-1".to_string()),
            upgrade_sequence: 0,
        },
    );
    tx.apply();
    Ok(id)
}

fn i4_packet_commitment(p: &Packet) -> Vec<u8> {
    let (rn, rh) = match p.timeout_height_on_b {
        TimeoutHeight::Never => (0, 0),
        TimeoutHeight::At(h) => (h.revision_number, h.revision_height),
    };
    let mut b = vec![];
    b.extend_from_slice(&p.timeout_timestamp_on_b.nanoseconds().to_be_bytes());
    b.extend_from_slice(&rn.to_be_bytes());
    b.extend_from_slice(&rh.to_be_bytes());
    b.extend_from_slice(&Sha256::digest(&p.data));
    Sha256::digest(&b).to_vec()
}

/// M-1: governance removes `xx-bnbchain` from `allowed_client_types` (e.g. an emergency stop
/// after a BNB client bug). The client then reports `Unauthorized`, and the v2 dispatcher
/// refuses its proofs, but the classic channel path calls `BnbLightClient` directly and still
/// accepts a BNB-proven `MsgRecvPacket`.
#[tokio::test]
async fn audit_m1_disallowed_bnb_client_still_verifies_classic_recv() -> Result<()> {
    let c = Chapel::load();
    let now = c.now_ms();
    let mut state = new_state(now);
    let id = packet_setup(&mut state, &c).await?;

    let p = Packet {
        sequence: Sequence(1),
        port_on_a: PortId::transfer(),
        chan_on_a: ChannelId::new(0),
        port_on_b: PortId::transfer(),
        chan_on_b: ChannelId::new(0),
        data: br#"{"denom":"0xae13d989dac2f0debff460ac112a837c89baa7cd","amount":"1","sender":"0x0000000000000000000000000000000000000001","receiver":"penumbra1test"}"#.to_vec(),
        timeout_height_on_b: TimeoutHeight::Never,
        timeout_timestamp_on_b: Timestamp::from_nanoseconds((now + 3_600_000) * 1_000_000)
            .unwrap(),
    };
    let path = "commitments/ports/transfer/channels/channel-0/sequences/1";
    let slot = client_bnb::membership::commitment_slot(path.as_bytes());
    let (root, proof) = synthetic_state(
        &HANDLER,
        &slot,
        &client_bnb::keccak256(&i4_packet_commitment(&p)),
    );
    let mut tx = state.try_begin_transaction().unwrap();
    tx.put_bnb_consensus_state::<MockHost>(
        &id,
        SYN_HEIGHT,
        &bnb::BnbConsensusState {
            state_root: root.to_vec(),
            timestamp_ms: c.ts_ms(TRUSTED) - 450,
            active_validator_set_hash: vec![0; 32],
            announced_validator_set_hash: vec![0; 32],
        },
    )
    .await?;
    // Governance: only Tendermint clients are allowed from now on.
    let mut params = tx.get_ibc_params().await?;
    params.allowed_client_types = vec!["07-tendermint".to_string()];
    tx.put_ibc_params(params);
    tx.apply();

    let now_t = state.get_current_block_timestamp().await?;
    assert_eq!(
        state.get_client_status(&id, now_t).await,
        ClientStatus::Unauthorized,
        "sanity: the BNB client reports Unauthorized"
    );

    let res = exec(
        &mut state,
        IbcRelay::RecvPacket(MsgRecvPacket {
            packet: p.clone(),
            proof_commitment_on_a: bnb::merkle_from_membership_proof(&proof).unwrap(),
            proof_height_on_a: bnb::bnb_height(SYN_HEIGHT).unwrap(),
            signer: "relayer".to_string(),
        }),
    )
    .await;
    assert!(
        res.is_err(),
        "M-1: classic RecvPacket over an Unauthorized (disallowed) xx-bnbchain client was accepted; \
         receipt written = {}",
        state.seen_packet(&p).await?
    );
    Ok(())
}

/// Set `allowed_client_types` (governance).
fn set_allowed(state: &mut State, types: &[&str]) {
    let mut tx = state.try_begin_transaction().unwrap();
    let mut params = futures::executor::block_on(tx.get_ibc_params()).unwrap();
    params.allowed_client_types = types.iter().map(|t| t.to_string()).collect();
    tx.put_ibc_params(params);
    tx.apply();
}

/// M-1 (fix): the classic send check of a BNB channel goes through `Dispatch::status`, so a
/// disallowed client type cannot be sent over either.
#[tokio::test]
async fn audit_m1_disallowed_bnb_client_blocks_classic_send() -> Result<()> {
    use penumbra_sdk_ibc::component::packet::{IBCPacket, SendPacketRead as _};
    let c = Chapel::load();
    let now = c.now_ms();
    let mut state = new_state(now);
    packet_setup(&mut state, &c).await?;
    let packet = || {
        IBCPacket::new(
            PortId::transfer(),
            ChannelId::new(0),
            ibc_types::core::client::Height::new(0, u64::MAX / 2).unwrap(),
            (now + 3_600_000) * 1_000_000,
            b"{}".to_vec(),
        )
    };
    let now_t = state.get_current_block_timestamp().await?;
    // control: allowed, the check passes
    state.send_packet_check(packet(), now_t).await?;

    set_allowed(&mut state, &["07-tendermint"]);
    let err = state
        .send_packet_check(packet(), now_t)
        .await
        .err()
        .expect("M-1: classic send over a disallowed xx-bnbchain client was accepted");
    assert!(format!("{err:#}").contains("Unauthorized"), "{err:#}");
    Ok(())
}

/// M-1 (fix): classic Tendermint packet proofs are refused for a disallowed `07-tendermint`
/// client before any proof work (channel and connection handshake proofs share the gate).
#[tokio::test]
async fn audit_m1_disallowed_tendermint_client_verifies_no_classic_proofs() -> Result<()> {
    use base64::prelude::*;
    use ibc_types::DomainType as _;
    use penumbra_sdk_ibc::component::ClientStateWriteExt as _;

    let mut state = new_state(Chapel::load().now_ms());
    // the Stargaze client state from the upstream create-client fixture
    let raw = BASE64_STANDARD
        .decode(include_str!("../src/component/test/create_client.msg").replace('\n', ""))
        .unwrap();
    let msg = MsgCreateClient::decode(raw.as_slice()).unwrap();
    let tm = ibc_types::lightclients::tendermint::client_state::ClientState::try_from(
        msg.client_state.clone(),
    )?;
    let id = ClientId::new(
        ibc_types::core::client::ClientType::new("07-tendermint".to_string()),
        0,
    )?;
    let mut tx = state.try_begin_transaction().unwrap();
    tx.put_client(&id, tm);
    tx.put_new_connection(
        &ConnectionId::new(0),
        ConnectionEnd {
            state: ConnectionState::Open,
            client_id: id.clone(),
            counterparty: ConnCounterparty {
                client_id: "07-tendermint-9".parse().unwrap(),
                connection_id: Some(ConnectionId::new(0)),
                prefix: MerklePrefix {
                    key_prefix: b"ibc".to_vec(),
                },
            },
            versions: vec![ConnectionVersion::default()],
            delay_period: std::time::Duration::from_secs(0),
        },
    )
    .await?;
    tx.put_channel(
        &ChannelId::new(0),
        &PortId::transfer(),
        ChannelEnd {
            state: ChannelState::Open,
            ordering: Order::Unordered,
            remote: ChanCounterparty::new(PortId::transfer(), Some(ChannelId::new(0))),
            connection_hops: vec![ConnectionId::new(0)],
            version: ChannelVersion::new("ics20-1".to_string()),
            upgrade_sequence: 0,
        },
    );
    tx.apply();
    let now = state.get_current_block_timestamp().await?;
    let recv = || {
        IbcRelay::RecvPacket(MsgRecvPacket {
            packet: Packet {
                sequence: Sequence(1),
                port_on_a: PortId::transfer(),
                chan_on_a: ChannelId::new(0),
                port_on_b: PortId::transfer(),
                chan_on_b: ChannelId::new(0),
                data: b"{}".to_vec(),
                timeout_height_on_b: TimeoutHeight::Never,
                timeout_timestamp_on_b: Timestamp::from_nanoseconds(
                    (now.unix_timestamp() as u64 + 3600) * 1_000_000_000,
                )
                .unwrap(),
            },
            proof_commitment_on_a: ibc_types::core::commitment::MerkleProof { proofs: vec![] },
            proof_height_on_a: ibc_types::core::client::Height::new(1, 1).unwrap(),
            signer: "relayer".to_string(),
        })
    };
    let unauthorized = |e: &anyhow::Error| format!("{e:#}").contains("not allowed");

    // control: allowed, the proof fails for other reasons (no consensus state, empty proof)
    let e = exec(&mut state, recv()).await.unwrap_err();
    assert!(!unauthorized(&e), "{e:#}");

    set_allowed(&mut state, &["xx-bnbchain"]);
    let e = exec(&mut state, recv()).await.unwrap_err();
    assert!(
        unauthorized(&e),
        "M-1: classic Tendermint recv proof is not gated by allowed_client_types: {e:#}"
    );
    Ok(())
}

/// M-2 (fix): a BNB client whose trusting period is shorter than the longest packet lifetime
/// (`max_timeout_delta_secs`) cannot be created: it could expire with packets in flight that
/// then never time out.
#[tokio::test]
async fn audit_m2_bnb_trusting_period_must_cover_packet_lifetime() -> Result<()> {
    let c = Chapel::load();
    let mut state = new_state(c.now_ms());
    let create = |trusting_period_secs: u64| {
        let mut cs = c.client_state(HANDLER);
        cs.trusting_period_secs = trusting_period_secs;
        IbcRelay::CreateClient(MsgCreateClient {
            client_state: bnb::to_any(bnb::BNB_CLIENT_STATE_TYPE_URL, &cs),
            consensus_state: bnb::to_any(
                bnb::BNB_CONSENSUS_STATE_TYPE_URL,
                &c.bootstrap_consensus_state(),
            ),
            signer: "relayer".to_string(),
        })
    };
    let max = penumbra_sdk_ibc::params::DEFAULT_MAX_TIMEOUT_DELTA_SECS;
    let err = exec(&mut state, create(max - 1)).await.unwrap_err();
    assert!(format!("{err:#}").contains("max_timeout_delta_secs"), "{err:#}");
    exec(&mut state, create(max)).await?;
    Ok(())
}

/// M-2 (fix): a frozen BNB client is recovered from an Active substitute tracking the same
/// chain and contract, keeping its id; mismatched substitutes are refused.
#[tokio::test]
async fn audit_m2_frozen_bnb_client_is_recovered_from_a_substitute() -> Result<()> {
    use penumbra_sdk_ibc::component::ClientRecoveryExt as _;
    let c = Chapel::load();
    let mut state = new_state(c.now_ms());
    let subject = packet_setup(&mut state, &c).await?;
    let now = state.get_current_block_timestamp().await?;

    // A substitute (any id of the same kind) one block ahead, with a fresh consensus state.
    let put_substitute = |state: &mut State, n: u64, handler: [u8; 20]| {
        let id = ClientId::new(bnb::LightClientKind::Bnb.client_type(), n).unwrap();
        let mut cs = c.client_state(handler);
        cs.latest_height = TRUSTED + 1;
        let cons = bnb::BnbConsensusState {
            state_root: vec![7; 32],
            timestamp_ms: c.ts_ms(TRUSTED) + 450,
            active_validator_set_hash: vec![0; 32],
            announced_validator_set_hash: vec![0; 32],
        };
        let mut tx = state.try_begin_transaction().unwrap();
        tx.put_bnb_client(&id, &cs);
        futures::executor::block_on(tx.put_bnb_consensus_state::<MockHost>(
            &id,
            TRUSTED + 1,
            &cons,
        ))
        .unwrap();
        tx.apply();
        id
    };
    let substitute = put_substitute(&mut state, 5, HANDLER);
    let other_contract = put_substitute(&mut state, 6, [0x43; 20]);
    assert_eq!(state.get_client_status(&substitute, now).await, ClientStatus::Active);

    // an Active subject is not recovered
    let mut tx = state.try_begin_transaction().unwrap();
    let err = tx
        .recover_client::<MockHost>(&subject, &substitute)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("must not be Active"), "{err:#}");
    drop(tx);

    // freeze the subject
    let mut tx = state.try_begin_transaction().unwrap();
    let mut frozen = tx.get_bnb_client_state(&subject).await?;
    frozen.frozen = true;
    tx.put_bnb_client(&subject, &frozen);
    tx.apply();
    assert_eq!(state.get_client_status(&subject, now).await, ClientStatus::Frozen);

    // a substitute for another IBC handler contract is refused
    let mut tx = state.try_begin_transaction().unwrap();
    let err = tx
        .recover_client::<MockHost>(&subject, &other_contract)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("IBC handler addresses must match"), "{err:#}");
    drop(tx);

    let mut tx = state.try_begin_transaction().unwrap();
    tx.recover_client::<MockHost>(&subject, &substitute).await?;
    tx.apply();
    assert_eq!(state.get_client_status(&subject, now).await, ClientStatus::Active);
    let recovered = state.get_bnb_client_state(&subject).await?;
    assert!(!recovered.frozen);
    assert_eq!(recovered.latest_height, TRUSTED + 1);
    assert_eq!(
        state
            .get_bnb_consensus_state(&subject, &bnb::bnb_height(TRUSTED + 1)?)
            .await?
            .state_root,
        vec![7; 32]
    );
    Ok(())
}

/// L-3 (fix): a BNB update prunes the client's expired consensus states (oldest first, never
/// the latest), so the stored heights list every update loads and sorts stays bounded by one
/// trusting period of updates.
#[tokio::test]
async fn audit_l3_bnb_update_prunes_expired_consensus_states() -> Result<()> {
    use ibc_types::core::client::msgs::MsgUpdateClient;
    let c = Chapel::load();
    let now = c.now_ms();
    let mut state = new_state(now);
    let id = packet_setup(&mut state, &c).await?;
    let trusting_ms = c.client_state(HANDLER).trusting_period_secs * 1000;
    let put = |state: &mut State, height: u64, timestamp_ms: u64| {
        let mut tx = state.try_begin_transaction().unwrap();
        futures::executor::block_on(tx.put_bnb_consensus_state::<MockHost>(
            &id,
            height,
            &bnb::BnbConsensusState {
                state_root: vec![1; 32],
                timestamp_ms,
                active_validator_set_hash: vec![0; 32],
                announced_validator_set_hash: vec![0; 32],
            },
        ))
        .unwrap();
        tx.apply();
    };
    // two expired, one still inside the trusting period
    put(&mut state, TRUSTED - 20, now - trusting_ms - 2_000);
    put(&mut state, TRUSTED - 10, now - trusting_ms);
    put(&mut state, TRUSTED - 5, now - trusting_ms + 60_000);

    exec(
        &mut state,
        IbcRelay::UpdateClient(MsgUpdateClient {
            client_id: id.clone(),
            client_message: bnb::to_any(bnb::BNB_HEADER_TYPE_URL, &c.step1()),
            signer: "relayer".to_string(),
        }),
    )
    .await?;

    let stored = |state: &State, n: u64| {
        futures::executor::block_on(
            state.get_bnb_consensus_state_opt(&id, &bnb::bnb_height(n).unwrap()),
        )
        .unwrap()
        .is_some()
    };
    assert!(!stored(&state, TRUSTED - 20), "L-3: expired consensus state kept");
    assert!(!stored(&state, TRUSTED - 10), "L-3: expired consensus state kept");
    assert!(stored(&state, TRUSTED - 5));
    assert!(stored(&state, TRUSTED));
    assert!(stored(&state, E1));
    let mut heights: Vec<u64> = state
        .get_verified_heights(&id)
        .await?
        .unwrap()
        .heights
        .iter()
        .map(|h| h.revision_height)
        .collect();
    heights.sort();
    assert_eq!(heights, vec![TRUSTED - 5, TRUSTED, E1]);
    Ok(())
}

/// L-1 (fix): gas pricing sees a BNB update's segment count (without the `component` feature).
#[test]
fn audit_l1_bnb_update_segments_are_counted_for_gas() {
    use ibc_types::core::client::msgs::MsgUpdateClient;
    assert_eq!(penumbra_sdk_ibc::BNB_HEADER_TYPE_URL, bnb::BNB_HEADER_TYPE_URL);
    let c = Chapel::load();
    let update = |h: &bnb::BnbHeader| {
        IbcRelay::UpdateClient(MsgUpdateClient {
            client_id: client0(),
            client_message: bnb::to_any(bnb::BNB_HEADER_TYPE_URL, h),
            signer: "relayer".to_string(),
        })
    };
    assert_eq!(update(&c.step1()).bnb_update_segments(), Some(1));
    assert_eq!(update(&c.step2()).bnb_update_segments(), Some(2));
    assert_eq!(update(&c.step7()).bnb_update_segments(), Some(7));
}

/// L-2 (fix): a BNB client past its trusting period (host time >= latest consensus time +
/// trusting period) verifies no proof, classic or v2 (ibc-go requires `Active`). The same
/// genuine classic `RecvPacket` is accepted while the client is Active.
#[tokio::test]
async fn audit_l2_expired_bnb_client_verifies_no_proof() -> Result<()> {
    async fn setup() -> Result<(State, IbcRelay, Packet)> {
        let c = Chapel::load();
        let mut state = new_state(c.now_ms());
        let id = packet_setup(&mut state, &c).await?;
        let p = Packet {
            sequence: Sequence(1),
            port_on_a: PortId::transfer(),
            chan_on_a: ChannelId::new(0),
            port_on_b: PortId::transfer(),
            chan_on_b: ChannelId::new(0),
            data: b"{}".to_vec(),
            timeout_height_on_b: TimeoutHeight::Never,
            timeout_timestamp_on_b: Timestamp::from_nanoseconds(u64::MAX / 2).unwrap(),
        };
        let path = "commitments/ports/transfer/channels/channel-0/sequences/1";
        let slot = client_bnb::membership::commitment_slot(path.as_bytes());
        let (root, proof) = synthetic_state(
            &HANDLER,
            &slot,
            &client_bnb::keccak256(&i4_packet_commitment(&p)),
        );
        let mut tx = state.try_begin_transaction().unwrap();
        tx.put_bnb_consensus_state::<MockHost>(
            &id,
            SYN_HEIGHT,
            &bnb::BnbConsensusState {
                state_root: root.to_vec(),
                timestamp_ms: c.ts_ms(TRUSTED) - 450,
                active_validator_set_hash: vec![0; 32],
                announced_validator_set_hash: vec![0; 32],
            },
        )
        .await?;
        tx.apply();
        let relay = IbcRelay::RecvPacket(MsgRecvPacket {
            packet: p.clone(),
            proof_commitment_on_a: bnb::merkle_from_membership_proof(&proof).unwrap(),
            proof_height_on_a: bnb::bnb_height(SYN_HEIGHT).unwrap(),
            signer: "relayer".to_string(),
        });
        Ok((state, relay, p))
    }
    let c = Chapel::load();
    let trusting_ms = c.client_state(HANDLER).trusting_period_secs * 1000;

    // control: Active, accepted
    let (mut state, relay, p) = setup().await?;
    exec(&mut state, relay).await?;
    assert!(state.seen_packet(&p).await?);

    // the host clock has reached the latest consensus time + trusting period
    let (mut state, relay, p) = setup().await?;
    let mut tx = state.try_begin_transaction().unwrap();
    tx.put_block_timestamp(10, tm_time(c.ts_ms(TRUSTED) + trusting_ms));
    tx.apply();
    let id = client0();
    let now_t = state.get_current_block_timestamp().await?;
    assert_eq!(state.get_client_status(&id, now_t).await, ClientStatus::Expired);
    let err = exec(&mut state, relay).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("Expired"),
        "L-2: proof accepted from an expired BNB client: {err:#}"
    );
    assert!(!state.seen_packet(&p).await?);
    Ok(())
}

/// H-1: IBC parameters written by a pre-upgrade binary (no `allowed_client_types`, no
/// `max_timeout_delta_secs`) no longer decode, so `get_ibc_params` (and `get_app_params`) fail
/// for every IBC action, and `begin_block` panics on the next scheduled parameter change.
#[tokio::test]
async fn audit_h1_pre_upgrade_ibc_params_still_decode() -> Result<()> {
    use penumbra_sdk_proto::core::component::ibc::v1::IbcParameters as PbIbcParameters;
    use prost::Message as _;
    let mut state = Arc::new(StateDelta::new(()));
    let legacy = PbIbcParameters {
        ibc_enabled: true,
        inbound_ics20_transfers_enabled: true,
        outbound_ics20_transfers_enabled: true,
        ..Default::default()
    };
    let mut tx = state.try_begin_transaction().unwrap();
    tx.put_raw(
        penumbra_sdk_ibc::component::state_key::ibc_params().to_string(),
        legacy.encode_to_vec(),
    );
    tx.apply();
    let res = state.get_ibc_params().await;
    assert!(
        res.is_ok(),
        "H-1: pre-upgrade IbcParameters no longer decode: {:#}",
        res.unwrap_err()
    );
    let p = res.unwrap();
    assert!(
        !p.allowed_client_types.is_empty(),
        "H-1: pre-upgrade params decode with allowed_client_types = [] (every client Unauthorized)"
    );
    Ok(())
}

/// Coverage (expected to PASS): non-UTF-8 v2 keys (sequence 200, `0xc8`) through pd's own
/// helpers on real `Storage`: write in a nested delta, apply, commit, read back through the
/// snapshot, prove membership with the raw-byte ICS23 verifier, a string prefix scan of the
/// `ibc-data` substore does not panic, then delete and prove absence.
#[tokio::test]
async fn audit_ok_non_utf8_v2_keys_round_trip_on_real_storage() -> Result<()> {
    use futures::StreamExt as _;
    use penumbra_sdk_ibc::component::v2::{
        proof::{verify_membership_raw, verify_non_membership_raw},
        state_key, V2StateReadExt as _, V2StateWriteExt as _,
    };
    use penumbra_sdk_ibc::v2::commitment::{build_merkle_path, packet_receipt_key};
    use penumbra_sdk_ibc::{IBC_PROOF_SPECS, IBC_SUBSTORE_PREFIX};
    use penumbra_sdk_proto::StateReadProto as _;

    let dir = tempfile::tempdir()?;
    let storage =
        cnidarium::Storage::load(dir.into_path(), vec![IBC_SUBSTORE_PREFIX.to_string()]).await?;
    let client = "07-tendermint-0";
    let seq = 200u64;
    let key = packet_receipt_key(client, seq);
    assert!(std::str::from_utf8(&key).is_err(), "key must be non-UTF-8");
    let path = build_merkle_path(&[b"ibc-data".to_vec(), Vec::new()], &key)?;

    // write in a nested delta, apply into the block delta, commit
    let mut block = StateDelta::new(storage.latest_snapshot());
    {
        let mut tx = StateDelta::new(&mut block);
        // keep the substore non-empty after the delete below (JMT cannot prove absence in an
        // empty tree; on a live chain ibc-data always holds client states)
        tx.put_raw(
            "ibc-data/clients/07-tendermint-0/clientType".to_string(),
            b"x".to_vec(),
        );
        tx.put_packet_receipt_v2(client, seq, [7u8; 32]);
        tx.put_packet_commitment_v2(client, seq, [9u8; 32]);
        assert!(tx.has_packet_receipt_v2(client, seq).await?);
        tx.apply();
    }
    assert!(block.has_packet_receipt_v2(client, seq).await?);
    storage.commit(block).await?;
    let snap = storage.latest_snapshot();
    assert!(snap.has_packet_receipt_v2(client, seq).await?);
    assert_eq!(
        snap.get_packet_commitment_v2(client, seq).await?,
        Some(vec![9u8; 32])
    );
    let root = snap.root_hash().await?.0.to_vec();
    let (v, proof) = snap.get_with_proof(state_key::commitment(&key)).await?;
    assert_eq!(v, Some(vec![7u8; 32]));
    verify_membership_raw(&proof, &IBC_PROOF_SPECS, &root, &path, &[7u8; 32])?;
    // a string-typed prefix scan over the substore must not panic on the byte key
    let n = snap.prefix_raw("ibc-data/").count().await;
    let _ = n;

    // delete, commit, prove absence
    let mut block = StateDelta::new(storage.latest_snapshot());
    {
        let mut tx = StateDelta::new(&mut block);
        tx.delete_packet_commitment_v2(client, seq);
        tx.delete_bytes(state_key::commitment(&key));
        tx.apply();
    }
    storage.commit(block).await?;
    let snap = storage.latest_snapshot();
    assert!(!snap.has_packet_receipt_v2(client, seq).await?);
    assert_eq!(snap.get_packet_commitment_v2(client, seq).await?, None);
    let root = snap.root_hash().await?.0.to_vec();
    let (v, proof) = snap.get_with_proof(state_key::commitment(&key)).await?;
    assert_eq!(v, None);
    verify_non_membership_raw(&proof, &IBC_PROOF_SPECS, &root, &path)?;
    let _ = snap
        .get_proto::<u64>("ibc-data/v2/nextSequenceSend/x")
        .await?;
    Ok(())
}
