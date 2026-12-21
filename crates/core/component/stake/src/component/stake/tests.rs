use anyhow::ensure;
use cnidarium::{StateDelta, TempStorage};
use decaf377_rdsa::{SigningKey, SpendAuth, VerificationKey};
use rand_core::OsRng;
use tendermint::PublicKey;

use crate::{
    component::{stake::address::validator_address, validator_handler::ValidatorDataRead},
    IdentityKey, StateWriteExt,
};

#[tokio::test]
/// Test that we do not delete rotated consensus keys from the [consensus key -> identity key] index.A
/// This is important to maintain because we want to be able to resolve byzantine evidence to a validator's
/// persistent identity even if they have rotated their consensus keys.
async fn test_persistent_identity_by_ck() -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt::try_init();
    let storage = TempStorage::new().await?;
    let mut state = StateDelta::new(storage.latest_snapshot());

    let rng = OsRng;
    let vk = VerificationKey::from(SigningKey::<SpendAuth>::new(OsRng));
    let persistent_identity = IdentityKey(vk.into());

    let old_ck_raw = ed25519_consensus::SigningKey::new(rng)
        .verification_key()
        .to_bytes();
    let new_ck_raw = ed25519_consensus::SigningKey::new(rng)
        .verification_key()
        .to_bytes();

    let old_ck = PublicKey::from_raw_ed25519(&old_ck_raw).expect("valid vk");
    let new_ck = PublicKey::from_raw_ed25519(&new_ck_raw).expect("valid vk");
    anyhow::ensure!(
        old_ck.to_hex() != new_ck.to_hex(),
        "the keys must encode to different hex strings for the test to be useful"
    );

    let old_address = validator_address(&old_ck);
    let new_address = validator_address(&new_ck);

    state.register_consensus_key(&persistent_identity, &old_ck);

    let retrieved_ck = state
        .lookup_consensus_key_by_comet_address(&old_address)
        .await
        .expect("key is registered");

    ensure!(
        retrieved_ck == old_ck,
        "the retrieved consensus key must match the initial ck"
    );

    let retrieved_id = state
        .lookup_identity_key_by_consensus_key(&retrieved_ck)
        .await
        .expect("key is found");
    ensure!(
        retrieved_id == persistent_identity,
        "the retrieved identity must match its persistent identity"
    );

    state.register_consensus_key(&persistent_identity, &new_ck);
    // We want to do a basic check that we can reach for the updated values
    // but CRUCIALLY, we want to make sure that we can associate an identity to
    // the old consenus key.
    let retrieved_ck = state
        .lookup_consensus_key_by_comet_address(&new_address)
        .await
        .expect("key is registered");
    ensure!(
        retrieved_ck == new_ck,
        "we must be able to find the updated ck"
    );

    let retrieved_id = state
        .lookup_identity_key_by_consensus_key(&retrieved_ck)
        .await
        .expect("key is found");
    ensure!(
        retrieved_id == persistent_identity,
        "the retrieved id must match the persistent identity, even after an update"
    );

    // CRUCIAL PART: can we find the persistent identity from a rotated comet address/consensus key?
    let culprit_ck = state
        .lookup_consensus_key_by_comet_address(&old_address)
        .await
        .expect("key must be found!");
    ensure!(
        culprit_ck == old_ck,
        "the old address must be associated with the old ck"
    );

    let culprit_id = state
        .lookup_identity_key_by_consensus_key(&culprit_ck)
        .await
        .expect("consensus key -> identity index is persistent across validator updates");
    ensure!(
        culprit_id == persistent_identity,
        "the retrieved identity must match the persistent identity that we setup"
    );

    Ok(())
}

#[tokio::test]
async fn deposit_to_validator_pool_grows_by_minted_delegation_tokens() -> anyhow::Result<()> {
    use crate::{
        component::validator_handler::{
            validator_store::{ValidatorPoolDeposit, ValidatorPoolTracker},
            ValidatorDataRead, ValidatorManager,
        },
        params::StakeParameters,
        rate::RateData,
        validator::Validator,
        FundingStreams, GovernanceKey,
    };
    use penumbra_sdk_num::Amount;
    use penumbra_sdk_sct::{component::clock::EpochManager, epoch::Epoch};

    let storage = TempStorage::new().await?;
    let mut s = StateDelta::new(storage.latest_snapshot());

    let epoch = Epoch {
        index: 5,
        start_height: 900,
    };
    s.put_block_height(1000);
    s.put_epoch_by_height(1000, epoch);
    s.put_epoch_by_height(epoch.start_height, epoch);
    s.put_stake_params(StakeParameters::default());

    let vk = VerificationKey::from(SigningKey::<SpendAuth>::new(OsRng));
    let ck_raw = ed25519_consensus::SigningKey::new(OsRng)
        .verification_key()
        .to_bytes();
    let id = IdentityKey(vk.into());
    let validator = Validator {
        identity_key: id,
        governance_key: GovernanceKey(vk),
        consensus_key: PublicKey::from_raw_ed25519(&ck_raw).unwrap(),
        name: "v".into(),
        website: "".into(),
        description: "".into(),
        enabled: true,
        funding_streams: FundingStreams::new(),
        sequence_number: 0,
    };
    // Exchange rate 1.5 (fixed-point, 1e8 scale): 1 UM -> 1/1.5 delegation tokens.
    s.add_validator(
        validator,
        RateData {
            identity_key: id,
            validator_reward_rate: 0u128.into(),
            validator_exchange_rate: 1_5000_0000u128.into(),
        },
    )
    .await?;
    s.set_validator_pool_size(&id, 1_000_000_000u128.into());

    let before = s.get_validator_pool_size(&id).await.unwrap();
    let minted = s
        .deposit_to_validator_pool(&id, 3_000_000u128.into())
        .await
        .expect("deposit should succeed");
    let after = s.get_validator_pool_size(&id).await.unwrap();

    assert_eq!(
        minted.amount,
        Amount::from(2_000_000u128),
        "3,000,000 UM at rate 1.5 mints 2,000,000 delegation tokens"
    );
    assert_eq!(
        after - before,
        minted.amount,
        "pool size should increase by the minted delegation tokens"
    );
    Ok(())
}

#[tokio::test]
async fn penalty_range_includes_the_end_epoch() -> anyhow::Result<()> {
    use crate::{component::SlashingData, state_key, Penalty};
    use penumbra_sdk_proto::StateWriteProto;

    let storage = TempStorage::new().await?;
    let mut s = StateDelta::new(storage.latest_snapshot());

    let vk = VerificationKey::from(SigningKey::<SpendAuth>::new(OsRng));
    let id = IdentityKey(vk.into());

    // Record a 10% penalty in epoch 7 only.
    let penalty = Penalty::from_percent(10);
    s.put(state_key::penalty::for_id_in_epoch(&id, 7), penalty);

    // A claim whose unbonding spans [5, 7] must see that penalty.
    let compounded = s.compounded_penalty_over_range(&id, 5, 7).await?;
    assert_eq!(
        compounded, penalty,
        "expected penalty in end epoch (7) to be included in [5, 7]"
    );

    // And a range that ends before epoch 7 must not.
    let before = s.compounded_penalty_over_range(&id, 5, 6).await?;
    assert_eq!(before, Penalty::from_percent(0));
    Ok(())
}
