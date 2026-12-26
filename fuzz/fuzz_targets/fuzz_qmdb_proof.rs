#![no_main]

use libfuzzer_sys::fuzz_target;
use penumbra_consensus_simplex::{verify_qmdb_inclusion, QmdbInclusionProof};

fuzz_target!(|data: &[u8]| {
    if data.len() < 34 || data.len() > 256 * 1024 {
        return;
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[..32]);
    let key_len = (data[32] as usize).min(data.len().saturating_sub(34));
    let val_len = (data[33] as usize).min(data.len().saturating_sub(34 + key_len));
    let key = &data[34..34 + key_len];
    let val = &data[34 + key_len..34 + key_len + val_len];
    let proof_bytes = &data[34 + key_len + val_len..];

    if let Ok(proof) = postcard::from_bytes::<QmdbInclusionProof>(proof_bytes) {
        // Must NEVER panic or slice out of bounds on arbitrary attacker proof bytes.
        let _ = verify_qmdb_inclusion(&root, key, val, &proof);
    }
});
