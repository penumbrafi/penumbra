//! brinance: IBC v2 (Eureka) BSC -> Penumbra on REAL Chapel state, through the full app.
//!
//! solidity-ibc-eureka v3.0.2 is deployed on BSC testnet (router `0x38A4…4771`, its client for
//! Penumbra `client-0`, counterparty `xx-bnbchain-0`). Packet seq 2 (ICS-20, 1 tNVDA,
//! `application/x-solidity-abi`) was sent in block 144767382. This test, with real Penumbra
//! transactions on the in-process mock-consensus node (`Consensus` -> `App::deliver_tx`):
//!
//! 1. creates `xx-bnbchain-0` from a Chapel trust root before the packet block and registers
//!    counterparty `client-0` with merkle prefix `[""]` in the same transaction;
//! 2. updates it with Parlia headers (BLS fast-finality, every epoch block) to the block of the
//!    recorded `eth_getProof`;
//! 3. relays `RecvPacketV2` with that proof: the packet commitment is proven against the
//!    Parlia-verified state root, the ICS-20 ABI payload is decoded by the shielded pool and a
//!    `transfer/xx-bnbchain-0/0x244f…691f` note is minted to the Penumbra receiver of the packet.
//!
//! Data: `crates/core/component/ibc/tests/data/bnb_chapel_eureka_seq2` (= brinance
//! `vectors/bsc/chapel/eureka-seq2`, see its README).

#[path = "../../component/ibc/tests/bnb_support/mod.rs"]
mod bnb_support;
mod common;

use {
    bnb_support::*,
    cnidarium::TempStorage,
    common::{BuilderExt as _, TempStorageExt as _},
    ibc_types::core::client::{
        msgs::{MsgCreateClient, MsgUpdateClient},
        ClientId,
    },
    penumbra_sdk_app::{
        genesis::{self, AppState},
        server::consensus::Consensus,
    },
    penumbra_sdk_asset::asset,
    penumbra_sdk_ibc::{
        component::{
            bnb::{self, BnbStateReadExt as _},
            state_key,
            v2::V2StateReadExt as _,
        },
        v2::{
            commitment::{commit_acknowledgement, commit_packet},
            MsgRecvPacket, MsgRegisterCounterparty,
        },
        IbcRelay,
    },
    penumbra_sdk_keys::{test_keys, Address},
    penumbra_sdk_mock_client::MockClient,
    penumbra_sdk_mock_consensus::TestNode,
    penumbra_sdk_num::Amount,
    penumbra_sdk_proto::{
        core::component::shielded_pool::v1::EventInboundFungibleTokenTransfer,
        event::ProtoEvent as _, DomainType as _, StateReadProto as _,
    },
    penumbra_sdk_test_subscriber::set_tracing_subscriber,
    penumbra_sdk_transaction::{TransactionParameters, TransactionPlan},
    std::str::FromStr as _,
    tap::{Tap as _, TapFallible as _},
};

fn tm_time(ms: u64) -> tendermint::Time {
    tendermint::Time::from_unix_timestamp((ms / 1000) as i64, ((ms % 1000) * 1_000_000) as u32)
        .unwrap()
}

async fn build_tx(client: &MockClient, relays: Vec<IbcRelay>) -> anyhow::Result<Vec<u8>> {
    let plan = TransactionPlan {
        actions: relays.into_iter().map(Into::into).collect(),
        memo: None,
        detection_data: None,
        transaction_parameters: TransactionParameters {
            chain_id: TestNode::<()>::CHAIN_ID.to_string(),
            ..Default::default()
        },
    };
    Ok(client.witness_auth_build(&plan).await?.encode_to_vec())
}

#[tokio::test]
async fn bnb_eureka_chapel_seq2_recv_mints_to_receiver() -> anyhow::Result<()> {
    let guard = set_tracing_subscriber();
    let e = EurekaSeq2::load();
    let storage = TempStorage::new_with_penumbra_prefixes().await?;
    let start = tm_time(e.now_ms());
    let mut node = {
        let app_state = AppState::Content(
            genesis::Content::default().with_chain_id(TestNode::<()>::CHAIN_ID.to_string()),
        );
        TestNode::builder()
            .single_validator()
            .with_initial_timestamp(start)
            .with_penumbra_auto_app_state(app_state)?
            .init_chain(Consensus::new(storage.clone()))
            .await
            .tap_ok(|e| tracing::info!(hash = %e.last_app_hash_hex(), "finished init chain"))?
    };
    let client = MockClient::new(test_keys::SPEND_KEY.clone())
        .with_sync_to_inner_storage(storage.clone())
        .await?;
    node.block().execute().await?;

    // 1. create + pair (one transaction)
    let id = ClientId::new(bnb::LightClientKind::Bnb.client_type(), 0)?;
    let create = IbcRelay::CreateClient(MsgCreateClient {
        client_state: bnb::to_any(bnb::BNB_CLIENT_STATE_TYPE_URL, &e.client_state()),
        consensus_state: bnb::to_any(
            bnb::BNB_CONSENSUS_STATE_TYPE_URL,
            &e.bootstrap_consensus_state(),
        ),
        signer: "relayer".to_string(),
    });
    let register = IbcRelay::RegisterCounterparty(MsgRegisterCounterparty {
        client_id: id.clone(),
        counterparty_merkle_prefix: vec![Vec::new()],
        counterparty_client_id: "client-0".into(),
        signer: String::new(),
    });
    let tx = build_tx(&client, vec![create, register]).await?;
    node.block().with_data(vec![tx]).execute().await?;
    let snap = storage.latest_snapshot();
    assert_eq!(
        snap.get_bnb_client_state(&id).await?.latest_height,
        e.trusted()
    );
    let cp = snap.get_counterparty(id.as_str()).await?.expect("paired");
    assert_eq!(cp.client_id, "client-0");
    assert_eq!(cp.merkle_prefix, vec![Vec::<u8>::new()]);

    // 2. Parlia update to the proof block
    let update = IbcRelay::UpdateClient(MsgUpdateClient {
        client_id: id.clone(),
        client_message: bnb::to_any(bnb::BNB_HEADER_TYPE_URL, &e.update()),
        signer: "relayer".to_string(),
    });
    let tx = build_tx(&client, vec![update]).await?;
    node.block().with_data(vec![tx]).execute().await?;
    let snap = storage.latest_snapshot();
    assert_eq!(
        snap.get_bnb_client_state(&id).await?.latest_height,
        e.proof_block()
    );
    let cons = snap
        .get_bnb_consensus_state(&id, &bnb::bnb_height(e.proof_block())?)
        .await?;
    assert_eq!(cons.state_root, e.state_root());

    // 3. RecvPacketV2 with the router's storage proof
    let packet = e.v2_packet();
    let (_, word, proof) = e.commitment_entry();
    assert_eq!(commit_packet(&packet).to_vec(), word);
    let recv = IbcRelay::RecvPacketV2(MsgRecvPacket {
        packet: packet.clone(),
        proof_commitment: bnb::merkle_from_membership_proof(&proof)?,
        proof_height: bnb::bnb_height(e.proof_block())?,
        signer: String::new(),
    });
    let tx = build_tx(&client, vec![recv]).await?;
    let (_, events) = node.block().with_data(vec![tx]).execute().await?;
    let snap = storage.latest_snapshot();
    assert!(snap.has_packet_receipt_v2(id.as_str(), 2).await?, "received");

    // success ack (ICS-20 `{"result":"AQ=="}`), not the universal error ack
    assert_eq!(
        snap.get_packet_acknowledgement_v2(id.as_str(), 2)
            .await?
            .expect("ack"),
        commit_acknowledgement(&[br#"{"result":"AQ=="}"#.to_vec()]).to_vec()
    );

    // the ICS-20 payload as decoded by pd, and the mint
    let ftpd = &e.packet["ics20_payload_decoded"];
    let receiver = Address::from_str(ftpd["receiver"].as_str().unwrap())?;
    let amount = Amount::from(ftpd["amount"].as_str().unwrap().parse::<u128>()?);
    assert_eq!(amount, Amount::from(1_000_000_000_000_000_000u128));
    let denom: asset::Metadata = format!(
        "transfer/{}/{}",
        id,
        ftpd["denom"].as_str().unwrap()
    )
    .as_str()
    .try_into()?;
    let inbound: Vec<_> = events
        .iter()
        .filter_map(|ev| EventInboundFungibleTokenTransfer::from_event(ev).ok())
        .collect();
    assert_eq!(inbound.len(), 1, "one inbound transfer event");
    let ev = &inbound[0];
    let ev_receiver: Address = ev.receiver.clone().expect("receiver").try_into()?;
    assert_eq!(ev_receiver, receiver);
    let ev_value: penumbra_sdk_asset::Value = ev.value.clone().expect("value").try_into()?;
    assert_eq!(ev_value.amount, amount);
    assert_eq!(ev_value.asset_id, denom.id());
    assert_eq!(ev.sender, ftpd["sender"].as_str().unwrap());
    let meta = ev.meta.clone().expect("meta");
    assert_eq!(meta.channel, "client-0");
    assert_eq!(meta.sequence, 2);
    // supply accounting for the voucher on this client
    let bal: Amount = snap
        .get(&state_key::ics20_value_balance::by_client_id(
            id.as_str(),
            &denom.id(),
        ))
        .await?
        .expect("value balance");
    assert_eq!(bal, amount);

    Ok(())
        .tap(|_| drop(node))
        .tap(|_| drop(storage))
        .tap(|_| drop(guard))
}
