use std::fmt::Display;

use anyhow::Context;
use anyhow::Result;
use penumbra_sdk_auction::params::AuctionParameters;
use penumbra_sdk_community_pool::params::CommunityPoolParameters;
use penumbra_sdk_dex::DexParameters;
use penumbra_sdk_distributions::params::DistributionsParameters;
use penumbra_sdk_fee::FeeParameters;
use penumbra_sdk_funding::params::FundingParameters;
use penumbra_sdk_governance::change::ParameterChange;
use penumbra_sdk_governance::{params::GovernanceParameters, tally::Ratio};
use penumbra_sdk_ibc::params::IBCParameters;
use penumbra_sdk_sct::params::SctParameters;
use penumbra_sdk_shielded_pool::params::ShieldedPoolParameters;
use penumbra_sdk_stake::params::StakeParameters;

use super::AppParameters;

pub trait ParameterChangeExt {
    fn apply_changes(&self, app_parameters: AppParameters) -> Result<AppParameters, anyhow::Error>;
}

impl ParameterChangeExt for ParameterChange {
    fn apply_changes(&self, app_parameters: AppParameters) -> Result<AppParameters, anyhow::Error> {
        // Check the changes against the denylist of banned parameters
        for _change in &self.changes {
            // TODO: implement denylist. each component should have a list of &'static str denied fields
        }

        let app_parameters_raw = serde_json::value::to_value(app_parameters.clone())
            .context("could not encode app parameters to json value")?;
        let new_app_parameters_raw = self
            .apply_changes_raw(app_parameters_raw)
            .context("error applying parameter changes")?;

        let new_app_parameters = serde_json::value::from_value(new_app_parameters_raw)
            .context("error parsing changed app parameters")?;

        // TODO: validation should be done in the components themselves,
        // in the domain type conversions (#3593).
        // Rather than checking against old parameters we should use a denylist
        // of fields that can't be changed.
        app_parameters
            .check_valid_update(&new_app_parameters)
            .context("parameter change was invalid")?;

        Ok(new_app_parameters)
    }
}

// The checks below validate that a parameter change is valid, since some parameter settings or
// combinations are nonsensical and should be rejected outright, regardless of governance.

#[deny(unused)] // We want to be really careful here to not examine fields!
impl AppParameters {
    pub fn check_valid_update(&self, new: &AppParameters) -> Result<()> {
        new.check_valid()?;
        // TODO: move the checks below into their respective components.
        // Tracked by #3593
        let AppParameters {
            chain_id,
            auction_params: AuctionParameters {},
            community_pool_params:
                CommunityPoolParameters {
                    community_pool_spend_proposals_enabled: _,
                },
            distributions_params:
                DistributionsParameters {
                    staking_issuance_per_block: _,
                    liquidity_tournament_incentive_per_block: _,
                    liquidity_tournament_end_block: _,
                },
            fee_params:
                FeeParameters {
                    fixed_gas_prices: _,
                    fixed_alt_gas_prices: _,
                },
            funding_params:
                FundingParameters {
                    liquidity_tournament: _,
                },
            governance_params:
                GovernanceParameters {
                    proposal_voting_blocks: _,
                    proposal_deposit_amount: _,
                    proposal_valid_quorum,
                    proposal_pass_threshold,
                    proposal_slash_threshold,
                },
            ibc_params:
                IBCParameters {
                    ibc_enabled: _,
                    inbound_ics20_transfers_enabled: _,
                    outbound_ics20_transfers_enabled: _,
                    allowed_client_types: _,
                    max_timeout_delta_secs: _,
                },
            sct_params: SctParameters { epoch_duration },
            shielded_pool_params: ShieldedPoolParameters { fmd_meta_params: _ },
            stake_params:
                StakeParameters {
                    active_validator_limit,
                    slashing_penalty_misbehavior: _,
                    slashing_penalty_downtime: _,
                    signed_blocks_window_len,
                    missed_blocks_maximum: _,
                    min_validator_stake: _,
                    unbonding_delay: _,
                },
            dex_params:
                DexParameters {
                    is_enabled: _,
                    fixed_candidates: _,
                    max_hops: _,
                    max_positions_per_pair: _,
                    max_execution_budget: _,
                },
            // IMPORTANT: Don't use `..` here! We want to ensure every single field is verified!
        } = self;

        // Ensure that certain parameters are not changed by the update:
        check_invariant([(chain_id, &new.chain_id, "chain ID")])?;
        check_invariant([
            (
                epoch_duration,
                &new.sct_params.epoch_duration,
                "epoch duration",
            ),
            (
                active_validator_limit,
                &new.stake_params.active_validator_limit,
                "active validator limit",
            ),
            (
                signed_blocks_window_len,
                &new.stake_params.signed_blocks_window_len,
                "signed blocks window length",
            ),
        ])?;
        check_invariant([
            (
                proposal_valid_quorum,
                &new.governance_params.proposal_valid_quorum,
                "proposal valid quorum",
            ),
            (
                proposal_pass_threshold,
                &new.governance_params.proposal_pass_threshold,
                "proposal pass threshold",
            ),
            (
                proposal_slash_threshold,
                &new.governance_params.proposal_slash_threshold,
                "proposal slash threshold",
            ),
        ])?;

        Ok(())
    }

    pub fn check_valid(&self) -> Result<()> {
        let AppParameters {
            chain_id,
            auction_params: AuctionParameters {},
            community_pool_params:
                CommunityPoolParameters {
                    community_pool_spend_proposals_enabled: _,
                },
            distributions_params:
                DistributionsParameters {
                    staking_issuance_per_block: _,
                    liquidity_tournament_incentive_per_block: _,
                    liquidity_tournament_end_block: _,
                },
            fee_params:
                FeeParameters {
                    fixed_gas_prices: _,
                    fixed_alt_gas_prices: _,
                },
            funding_params:
                FundingParameters {
                    liquidity_tournament: _,
                },
            governance_params:
                GovernanceParameters {
                    proposal_voting_blocks,
                    proposal_deposit_amount,
                    proposal_valid_quorum,
                    proposal_pass_threshold,
                    proposal_slash_threshold,
                },
            ibc_params:
                IBCParameters {
                    ibc_enabled,
                    inbound_ics20_transfers_enabled,
                    outbound_ics20_transfers_enabled,
                    allowed_client_types,
                    max_timeout_delta_secs,
                },
            sct_params: SctParameters { epoch_duration },
            shielded_pool_params: ShieldedPoolParameters { fmd_meta_params: _ },
            stake_params:
                StakeParameters {
                    active_validator_limit,
                    slashing_penalty_misbehavior,
                    slashing_penalty_downtime,
                    signed_blocks_window_len,
                    missed_blocks_maximum,
                    min_validator_stake,
                    unbonding_delay,
                },
            dex_params:
                DexParameters {
                    is_enabled: _,
                    fixed_candidates: _,
                    max_hops: _,
                    max_positions_per_pair: _,
                    max_execution_budget: _,
                },
            // IMPORTANT: Don't use `..` here! We want to ensure every single field is verified!
        } = self;

        check_all([
            (!chain_id.is_empty(), "chain ID must be a non-empty string"),
            (
                *epoch_duration >= 1,
                "epoch duration must be at least one block",
            ),
            (
                *unbonding_delay >= epoch_duration * 2 + 1,
                "unbonding must take at least two epochs",
            ),
            (
                *active_validator_limit > 3,
                "active validator limit must be at least 4",
            ),
            (
                *slashing_penalty_misbehavior >= 1,
                "slashing penalty (misbehavior) must be at least 1 basis point",
            ),
            (
                *slashing_penalty_misbehavior <= 100_000_000,
                "slashing penalty (misbehavior) must be at most 10,000 basis points^2",
            ),
            (
                *slashing_penalty_downtime >= 1,
                "slashing penalty (downtime) must be at least 1 basis point",
            ),
            (
                *slashing_penalty_downtime <= 100_000_000,
                "slashing penalty (downtime) must be at most 10,000 basis points^2",
            ),
            (
                *signed_blocks_window_len >= 2,
                "signed blocks window length must be at least 2",
            ),
            (
                *missed_blocks_maximum >= 1,
                "missed blocks maximum must be at least 1",
            ),
            (
                (!*inbound_ics20_transfers_enabled && !*outbound_ics20_transfers_enabled)
                    || *ibc_enabled,
                "IBC must be enabled if either inbound or outbound ICS20 transfers are enabled",
            ),
            (
                *max_timeout_delta_secs >= 1,
                "IBC max timeout delta must be at least 1 second",
            ),
            (
                // audit H-1: `[]` is what parameters stored before this field existed decode
                // to, and reading them yields the compiled-in defaults, so an explicit `[]`
                // could not be told apart from "unset". To stop all IBC, set `ibc_enabled =
                // false`.
                !allowed_client_types.is_empty(),
                "IBC allowed client types must not be empty (use ibc_enabled = false to stop IBC)",
            ),
            (
                allowed_client_types.iter().all(|t| {
                    penumbra_sdk_ibc::component::LightClientKind::from_client_type(t).is_ok()
                }),
                "IBC allowed client types must be compiled-in light client types",
            ),
            (
                allowed_client_types
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == allowed_client_types.len(),
                "IBC allowed client types must not repeat",
            ),
            (
                *proposal_voting_blocks >= 1,
                "proposal voting blocks must be at least 1",
            ),
            (
                *proposal_deposit_amount >= 1u64.into(),
                "proposal deposit amount must be at least 1",
            ),
            (
                *proposal_valid_quorum > Ratio::new(0, 1),
                "proposal valid quorum must be greater than 0",
            ),
            (
                *proposal_pass_threshold >= Ratio::new(1, 2),
                "proposal pass threshold must be greater than or equal to 1/2",
            ),
            (
                *proposal_slash_threshold > Ratio::new(1, 2),
                "proposal slash threshold must be greater than 1/2",
            ),
            (
                *min_validator_stake >= 1_000_000u128.into(),
                "the minimum validator stake must be at least 1penumbra",
            ),
        ])
    }
}

/// Ensure all of the booleans are true, and if any are false, generate an error describing which
/// failed, based on the provided descriptions.
fn check_all<'a>(checks: impl IntoIterator<Item = (bool, impl Display + 'a)>) -> Result<()> {
    let failed_because = checks
        .into_iter()
        .filter_map(|(ok, description)| {
            if !ok {
                Some(description.to_string())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();

    if !failed_because.is_empty() {
        anyhow::bail!("invalid chain parameters: {}", failed_because.join(", "));
    }

    Ok(())
}

/// Ensure that all of the provided pairs of values are equal, and if any are not, generate an error
/// stating that the varying names can't be changed.
fn check_invariant<'a, T: Eq + 'a>(
    sides: impl IntoIterator<Item = (&'a T, &'a T, impl Display + 'a)>,
) -> Result<()> {
    check_all(
        sides
            .into_iter()
            .map(|(old, new, name)| ((*old == *new), format!("{name} can't be changed"))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> AppParameters {
        AppParameters {
            chain_id: "penumbra-testnet-brinance-1".into(),
            ..Default::default()
        }
    }

    /// brinance: the IBC v2 params `allowed_client_types` and `max_timeout_delta_secs`.
    #[test]
    fn ibc_params_are_validated() {
        let base = params();
        base.check_valid().unwrap();

        let mut p = params();
        p.ibc_params.max_timeout_delta_secs = 0;
        let err = p.check_valid().unwrap_err();
        assert!(format!("{err:#}").contains("max timeout delta"), "{err:#}");

        let mut p = params();
        p.ibc_params.allowed_client_types = vec!["08-wasm".into()];
        let err = p.check_valid().unwrap_err();
        assert!(
            format!("{err:#}").contains("allowed client types"),
            "{err:#}"
        );

        let mut p = params();
        p.ibc_params.allowed_client_types = vec!["xx-bnbchain".into(), "xx-bnbchain".into()];
        assert!(p.check_valid().is_err());

        // governance may narrow the list and change the timeout bound
        let mut p = params();
        p.ibc_params.allowed_client_types = vec!["xx-bnbchain".into()];
        p.ibc_params.max_timeout_delta_secs = 3600;
        base.check_valid_update(&p).unwrap();
        // audit H-1: but not to none: `[]` is the pre-upgrade (unset) encoding, read back as
        // the defaults. Stopping IBC is `ibc_enabled = false`.
        p.ibc_params.allowed_client_types = vec![];
        let err = base.check_valid_update(&p).unwrap_err();
        assert!(format!("{err:#}").contains("must not be empty"), "{err:#}");
    }

    /// audit H-1: app parameters whose IBC part was stored by a pre-upgrade binary (no
    /// `allowed_client_types`, no `max_timeout_delta_secs`) still read, are valid, and a
    /// parameter change scheduled before the upgrade applies to them (the `begin_block` path).
    #[tokio::test]
    async fn pre_upgrade_ibc_params_read_and_accept_a_parameter_change() {
        use crate::app::{StateReadExt as _, StateWriteExt as _};
        use cnidarium::{StateDelta, StateWrite as _};
        use penumbra_sdk_governance::change::EncodedParameter;
        use penumbra_sdk_proto::core::component::ibc::v1::IbcParameters as PbIbcParameters;
        use prost::Message as _;

        let mut state = StateDelta::new(());
        state.put_chain_id(params().chain_id);
        state.put_app_params(params());
        let legacy = PbIbcParameters {
            ibc_enabled: true,
            inbound_ics20_transfers_enabled: true,
            outbound_ics20_transfers_enabled: true,
            ..Default::default()
        };
        state.put_raw(
            penumbra_sdk_ibc::component::state_key::ibc_params().to_string(),
            legacy.encode_to_vec(),
        );

        let old = state
            .get_app_params()
            .await
            .expect("pre-upgrade params read");
        old.check_valid().expect("pre-upgrade params read as valid");
        assert_eq!(old.ibc_params, IBCParameters::default());

        let change = ParameterChange {
            changes: vec![EncodedParameter {
                component: "ibcParams".into(),
                key: "outboundIcs20TransfersEnabled".into(),
                value: "false".into(),
            }],
            preconditions: vec![],
        };
        let new = change.apply_changes(old).expect("scheduled change applies");
        assert!(!new.ibc_params.outbound_ics20_transfers_enabled);
        assert_eq!(
            new.ibc_params.allowed_client_types,
            IBCParameters::default().allowed_client_types
        );
    }
}
