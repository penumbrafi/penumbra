//! AUDIT PoC (pd-ibc-v2, finding C-1): the ICS-20 v2 receive path does not check that the
//! payload's *source* port is `transfer`.
//!
//! IBC v2 has no channel handshake that binds a port pair. On a solidity-ibc-eureka router any
//! contract can register itself permissionlessly (`ICS26Router.addIBCApp(address)`, port id =
//! the contract's hex address) and send a packet with `destPort = "transfer"` and arbitrary
//! payload bytes. The router commits it, the light client proof is genuine, and pd hands it to
//! `Ics20Transfer::recv_payload_v2`. ibc-go v10 (`apps/transfer/v2/ibc_module.go`) and Eureka's
//! own `ICS20Transfer.onRecvPacket` both reject `sourcePort != "transfer"`; pd does not.
//!
//! The light-client layer is not involved here: the attacker's packet *is* committed by the
//! counterparty, so the proof passes. These tests drive the application callback directly with
//! that (genuinely committed) packet.
//!
//! Both tests failed before the fix (commit 5fa7e71b5) and are kept as regression tests. The
//! I-3 and I-7 tests below cover the inbound switch and zero amounts on the same path.

use std::str::FromStr as _;

use cnidarium::StateDelta;
use futures::executor::block_on;
use penumbra_sdk_asset::asset;
use penumbra_sdk_ibc::component::{
    state_key::ics20_value_balance, v2::AppHandlerV2 as _, StateReadExt as _, StateWriteExt as _,
};
use penumbra_sdk_ibc::v2::{Packet, Payload};
use penumbra_sdk_num::Amount;
use penumbra_sdk_proto::{StateReadProto as _, StateWriteProto as _};
use penumbra_sdk_shielded_pool::component::Ics20Transfer;

/// Our (Penumbra) client for the BNB chain, paired with the router's `client-0`.
const OUR_CLIENT: &str = "xx-bnbchain-0";
const THEIR_CLIENT: &str = "client-0";
/// A port id Eureka hands out permissionlessly: the attacker contract's address.
const ATTACKER_PORT: &str = "0x000000000000000000000000000000000000dead";

fn receiver() -> String {
    penumbra_sdk_keys::test_keys::ADDRESS_0.to_string()
}

fn packet(seq: u64, source_port: &str, denom: &str, amount: &str) -> (Packet, Payload) {
    let json = serde_json::json!({
        "denom": denom,
        "amount": amount,
        "sender": "0x0000000000000000000000000000000000000001",
        "receiver": receiver(),
        "memo": "",
    });
    let payload = Payload {
        source_port: source_port.into(),
        destination_port: "transfer".into(),
        version: "ics20-1".into(),
        encoding: "application/json".into(),
        value: serde_json::to_vec(&json).unwrap(),
    };
    let packet = Packet {
        sequence: seq,
        source_client: THEIR_CLIENT.into(),
        destination_client: OUR_CLIENT.into(),
        timeout_timestamp: 4_000_000_000,
        payloads: vec![payload.clone()],
    };
    (packet, payload)
}

/// A state with the default IBC parameters (always present on a chain; the ICS-20 app reads
/// the inbound switch, audit I-3).
fn state() -> StateDelta<()> {
    let mut state = StateDelta::new(());
    state.put_ibc_params(penumbra_sdk_ibc::params::IBCParameters::default());
    state
}

fn um() -> asset::Id {
    asset::Metadata::try_from("upenumbra").unwrap().id()
}

/// Escrow drain: an attacker-port packet whose denom carries the attacker's own port as the
/// "return" prefix unescrows Penumbra-native UM that honest users escrowed over `OUR_CLIENT`.
#[test]
fn audit_c1_foreign_source_port_drains_v2_escrow() {
    block_on(async {
        let mut state = state();
        let key = ics20_value_balance::by_client_id(OUR_CLIENT, &um());
        // Honest users escrowed 1_000_000 upenumbra towards BNB over our client.
        state.put(key.clone(), Amount::from(1_000_000u64));

        // Control: a genuine return of 1 upenumbra from the counterparty's transfer app works
        // (proves the harness can mint and unescrow).
        let (p, pl) = packet(1, "transfer", "transfer/client-0/upenumbra", "1");
        Ics20Transfer::recv_payload_v2(&mut state, &p, &pl)
            .await
            .expect("control: genuine transfer-port return must succeed");
        let left: Amount = state.get(&key).await.unwrap().unwrap();
        assert_eq!(left, Amount::from(999_999u64));

        // Attack: a non-transfer port, denom prefixed with that port.
        let denom = format!("{ATTACKER_PORT}/{THEIR_CLIENT}/upenumbra");
        let (p, pl) = packet(2, ATTACKER_PORT, &denom, "999999");
        let res = Ics20Transfer::recv_payload_v2(&mut state, &p, &pl).await;
        let left: Amount = state.get(&key).await.unwrap().unwrap();
        assert!(
            res.is_err(),
            "C-1: packet from source port {ATTACKER_PORT:?} was accepted by the ICS-20 v2 app; \
             escrow left = {left} (expected the payload to be rejected and escrow untouched)"
        );
    })
}

/// Counterfeit voucher: an attacker-port packet mints the *same* voucher asset as the genuine
/// transfer app does for the same base denom, with nothing locked on the counterparty. The
/// counterfeit can then be sent back over the genuine path to unlock real escrow there.
#[test]
fn audit_c1_foreign_source_port_mints_genuine_voucher() {
    block_on(async {
        let mut state = state();
        let token = "0x337610d27c682e347c9cd60bd4b3b107c9d34ddd"; // e.g. a BEP-20 on BSC
        let voucher = asset::Metadata::try_from(format!("transfer/{OUR_CLIENT}/{token}").as_str())
            .unwrap()
            .id();
        let key = ics20_value_balance::by_client_id(OUR_CLIENT, &voucher);

        let (p, pl) = packet(1, ATTACKER_PORT, token, "1000000000000000000000000");
        let res = Ics20Transfer::recv_payload_v2(&mut state, &p, &pl).await;
        let minted: Option<Amount> = state.get(&key).await.unwrap();
        assert!(
            res.is_err(),
            "C-1: source port {ATTACKER_PORT:?} minted voucher {voucher} (value balance now \
             {minted:?}), indistinguishable from transfer-app vouchers"
        );
        let _ = penumbra_sdk_keys::Address::from_str(&receiver()).unwrap();
    })
}

/// audit I-3: with `inbound_ics20_transfers_enabled = false` an IBC v2 transfer is refused (the
/// packet is acknowledged with the error ack, so the sender is refunded) and nothing is minted.
#[test]
fn audit_i3_inbound_switch_applies_to_v2() {
    block_on(async {
        let mut state = state();
        let key = ics20_value_balance::by_client_id(OUR_CLIENT, &um());
        state.put(key.clone(), Amount::from(10u64));
        let (p, pl) = packet(1, "transfer", "transfer/client-0/upenumbra", "1");

        let mut params = state.get_ibc_params().await.unwrap();
        params.inbound_ics20_transfers_enabled = false;
        state.put_ibc_params(params.clone());
        let err = Ics20Transfer::recv_payload_v2(&mut state, &p, &pl)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("inbound ICS-20 transfers are disabled"), "{err:#}");
        let left: Amount = state.get(&key).await.unwrap().unwrap();
        assert_eq!(left, Amount::from(10u64));

        // control: enabled again, the same packet is received
        params.inbound_ics20_transfers_enabled = true;
        state.put_ibc_params(params);
        Ics20Transfer::recv_payload_v2(&mut state, &p, &pl)
            .await
            .unwrap();
        let left: Amount = state.get(&key).await.unwrap().unwrap();
        assert_eq!(left, Amount::from(9u64));
    })
}

/// audit I-7: a zero-amount v2 transfer is refused (ibc-go and Eureka refuse to send one).
#[test]
fn audit_i7_zero_amount_v2_receive_is_refused() {
    block_on(async {
        let mut state = state();
        let token = "0x337610d27c682e347c9cd60bd4b3b107c9d34ddd";
        let (p, pl) = packet(1, "transfer", token, "0");
        let err = Ics20Transfer::recv_payload_v2(&mut state, &p, &pl)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("must be positive"), "{err:#}");
        let (p, pl) = packet(2, "transfer", token, "1");
        Ics20Transfer::recv_payload_v2(&mut state, &p, &pl)
            .await
            .unwrap();
    })
}
