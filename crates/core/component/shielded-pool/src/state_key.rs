pub mod denom_metadata_by_asset {
    use penumbra_sdk_asset::asset;
    use std::string::String;

    pub fn prefix() -> &'static str {
        "shielded_pool/assets/"
    }

    pub fn by_asset_id(asset_id: &asset::Id) -> String {
        format!("shielded_pool/assets/{asset_id}/denom")
    }
}

// State keys used to temporarily store payloads and nullifiers to be inserted into the compact
// block
pub fn pending_notes() -> &'static str {
    "shielded_pool/pending_notes"
}

pub fn pending_rolled_up_payloads() -> &'static str {
    "shielded_pool/pending_rolled_up_payloads"
}

pub fn shielded_pool_params() -> &'static str {
    "shielded_pool/params"
}

/// Persistent flag set at the `penumbra-2` upgrade height to freeze all new `penumbra-1`
/// Groth16 outputs while keeping `Spend` open so legacy notes can migrate out.
pub fn penumbra1_outputs_frozen() -> &'static str {
    "shielded_pool/penumbra1_outputs_frozen"
}

/// Per-asset audited supply cap for `penumbra-1 -> penumbra-2` turnstile migrations.
pub fn penumbra1_turnstile_cap(asset_id: &penumbra_sdk_asset::asset::Id) -> std::string::String {
    format!("shielded_pool/turnstile_cap/{asset_id}")
}

/// Per-asset cumulative migrated amount recorded by the `penumbra-1 -> penumbra-2` turnstile.
pub fn penumbra1_turnstile_migrated(
    asset_id: &penumbra_sdk_asset::asset::Id,
) -> std::string::String {
    format!("shielded_pool/turnstile_migrated/{asset_id}")
}
