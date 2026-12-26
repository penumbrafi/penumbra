#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use penumbra_pq_bridge_contract::{
    call_rotate_epoch_bytes, call_settle_packet_bytes, BridgeVaultState,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let state = BridgeVaultState {
        chain_id: 420_420_417,
        epoch: 0,
        validators: Vec::new(),
        processed_packets: BTreeSet::new(),
        paused: false,
    };
    let Ok(state_bytes) = postcard::to_allocvec(&state) else {
        return;
    };
    // Must NEVER panic or accept any proof with an empty validator set!
    assert!(call_settle_packet_bytes(&state_bytes, data).is_err());
    assert!(call_rotate_epoch_bytes(&state_bytes, data).is_err());
});
