use penumbra_consensus_simplex::{
    effective_caps_with_gov, effective_max_block_pq_bytes, effective_max_block_pq_txs,
    replicated::select_pq_mempool_batch,
};
use penumbra_pq_pool::pool::PqGovernanceConfig;
use penumbra_pq_pool::{FeeMarket2dConfig, FeeMarket2dState};

#[test]
fn effective_caps_gov_overrides_env_only_when_version_nonzero() {
    let env_txs = effective_max_block_pq_txs();
    let env_bytes = effective_max_block_pq_bytes();
    assert_eq!(effective_caps_with_gov(None, false), (env_txs, env_bytes));

    let v0 = PqGovernanceConfig::default();
    assert_eq!(v0.config_version, 0);
    assert_eq!(effective_caps_with_gov(Some(&v0), false), (env_txs, env_bytes));

    let mut v1 = PqGovernanceConfig::default();
    v1.max_block_pq_txs = 128;
    v1.max_block_pq_bytes = 12 * 1024 * 1024;
    v1.config_version = 1;
    assert_eq!(
        effective_caps_with_gov(Some(&v1), false),
        (128, 12 * 1024 * 1024)
    );
}

#[test]
fn select_batch_with_live_enabled_fee_market_drops_zero_fee_txs() {
    let fm = FeeMarket2dState::new_enabled(FeeMarket2dConfig::mainnet_default()).unwrap();
    let mempool = vec![([0x01; 32], vec![0xAA; 64])];
    let (sel, _) = select_pq_mempool_batch(&mempool, 64, 1_000_000, 2_000_000, 0, Some(&fm));
    assert!(sel.is_empty());
}
