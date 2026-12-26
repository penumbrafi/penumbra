#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use penumbra_pq_pool::{verify_tx_independent_with_min_profile, PqTransaction, SecurityProfile};

fuzz_target!(|data: &[u8]| {
    if data.len() > 512 * 1024 {
        return;
    }
    if let Ok(tx) = postcard::from_bytes::<PqTransaction>(data) {
        let anchors = BTreeSet::new();
        // Must NEVER panic, OOM, or accept a forged tx against an empty anchor set.
        let res = verify_tx_independent_with_min_profile(
            &tx,
            &anchors,
            SecurityProfile::Classical100,
            |_| false,
        );
        assert!(res.is_err(), "forged tx accepted against empty anchor set!");
    }
});
