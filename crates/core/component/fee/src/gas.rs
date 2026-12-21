use std::{
    iter::Sum,
    ops::{Add, AddAssign},
};

use penumbra_sdk_asset::{asset, Value, STAKING_TOKEN_ASSET_ID};
use serde::{Deserialize, Serialize};

use penumbra_sdk_num::Amount;
use penumbra_sdk_proto::{core::component::fee::v1 as pb, DomainType};

use crate::Fee;

/// Represents the different resources that a transaction can consume,
/// for purposes of calculating multidimensional fees based on real
/// transaction resource consumption.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "pb::Gas", into = "pb::Gas")]
pub struct Gas {
    pub block_space: u64,
    pub compact_block_space: u64,
    pub verification: u64,
    pub execution: u64,
}

impl DomainType for Gas {
    type Proto = pb::Gas;
}

impl From<Gas> for pb::Gas {
    fn from(gas: Gas) -> Self {
        pb::Gas {
            block_space: gas.block_space,
            compact_block_space: gas.compact_block_space,
            verification: gas.verification,
            execution: gas.execution,
        }
    }
}

impl TryFrom<pb::Gas> for Gas {
    type Error = anyhow::Error;

    fn try_from(proto: pb::Gas) -> Result<Self, Self::Error> {
        Ok(Gas {
            block_space: proto.block_space,
            compact_block_space: proto.compact_block_space,
            verification: proto.verification,
            execution: proto.execution,
        })
    }
}

impl Gas {
    pub fn zero() -> Self {
        Self {
            block_space: 0,
            compact_block_space: 0,
            verification: 0,
            execution: 0,
        }
    }
}

impl Add for Gas {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self {
            block_space: self.block_space + rhs.block_space,
            compact_block_space: self.compact_block_space + rhs.compact_block_space,
            verification: self.verification + rhs.verification,
            execution: self.execution + rhs.execution,
        }
    }
}

impl AddAssign for Gas {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sum for Gas {
    fn sum<I: Iterator<Item = Gas>>(iter: I) -> Gas {
        iter.fold(Gas::zero(), |acc, x| acc + x)
    }
}

/// Expresses the price of each unit of gas in terms of the staking token.
///
/// These prices have an implicit denominator of 1,000 relative to the base unit
/// of the staking token, so gas price 1,000 times 1 unit of gas is 1 base unit
/// of staking token.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "pb::GasPrices", into = "pb::GasPrices")]
pub struct GasPrices {
    pub asset_id: asset::Id,
    pub block_space_price: u64,
    pub compact_block_space_price: u64,
    pub verification_price: u64,
    pub execution_price: u64,
}

impl Default for GasPrices {
    fn default() -> Self {
        Self {
            asset_id: *STAKING_TOKEN_ASSET_ID,
            block_space_price: 0,
            compact_block_space_price: 0,
            verification_price: 0,
            execution_price: 0,
        }
    }
}

impl GasPrices {
    pub fn zero() -> Self {
        Self::default()
    }

    /// Use these gas prices to calculate the fee for a given gas vector.
    pub fn fee(&self, gas: &Gas) -> Fee {
        // Compute each price * gas product in u128 before scaling by 1,000.
        fn cost(price: u64, gas: u64) -> u128 {
            (u128::from(price) * u128::from(gas)) / 1_000
        }
        let amount = Amount::from(
            cost(self.block_space_price, gas.block_space)
                + cost(self.compact_block_space_price, gas.compact_block_space)
                + cost(self.verification_price, gas.verification)
                + cost(self.execution_price, gas.execution),
        );

        Fee(Value {
            asset_id: self.asset_id,
            amount,
        })
    }
}

impl DomainType for GasPrices {
    type Proto = pb::GasPrices;
}

impl From<GasPrices> for pb::GasPrices {
    fn from(prices: GasPrices) -> Self {
        pb::GasPrices {
            // Skip serializing the asset ID if it's the staking token.
            asset_id: if prices.asset_id == *STAKING_TOKEN_ASSET_ID {
                None
            } else {
                Some(prices.asset_id.into())
            },
            block_space_price: prices.block_space_price,
            compact_block_space_price: prices.compact_block_space_price,
            verification_price: prices.verification_price,
            execution_price: prices.execution_price,
        }
    }
}

impl TryFrom<pb::GasPrices> for GasPrices {
    type Error = anyhow::Error;

    fn try_from(proto: pb::GasPrices) -> Result<Self, Self::Error> {
        Ok(GasPrices {
            block_space_price: proto.block_space_price,
            compact_block_space_price: proto.compact_block_space_price,
            verification_price: proto.verification_price,
            execution_price: proto.execution_price,
            asset_id: proto
                .asset_id
                .map(TryInto::try_into)
                .transpose()?
                .unwrap_or_else(|| *STAKING_TOKEN_ASSET_ID),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prices(price: u64) -> GasPrices {
        GasPrices {
            asset_id: *STAKING_TOKEN_ASSET_ID,
            block_space_price: price,
            compact_block_space_price: price,
            verification_price: price,
            execution_price: price,
        }
    }

    fn gas(amount: u64) -> Gas {
        Gas {
            block_space: amount,
            compact_block_space: amount,
            verification: amount,
            execution: amount,
        }
    }

    #[test]
    fn fee_matches_the_old_formula_for_ordinary_values() {
        // Mainnet-scale UM prices (60 / 1556 / 1 / 1) against a typical gas vector.
        let prices = GasPrices {
            asset_id: *STAKING_TOKEN_ASSET_ID,
            block_space_price: 60,
            compact_block_space_price: 1556,
            verification_price: 1,
            execution_price: 1,
        };
        let gas = Gas {
            block_space: 5_000,
            compact_block_space: 300,
            verification: 1_000,
            execution: 10,
        };
        // 300 + 466 + 1 + 0: execution's 10 * 1 / 1,000 rounds down to zero.
        let expected = 767u64;
        assert_eq!(prices.fee(&gas).amount(), Amount::from(expected));
    }

    #[test]
    fn fee_handles_large_u128_products() {
        let fee = prices(u64::MAX).fee(&gas(2));
        let per_dimension = (u128::from(u64::MAX) * 2) / 1_000;
        assert_eq!(fee.amount(), Amount::from(4 * per_dimension));
    }

    #[test]
    fn fee_at_the_maximum_inputs_is_exact() {
        let fee = prices(u64::MAX).fee(&gas(u64::MAX));
        let per_dimension = (u128::from(u64::MAX) * u128::from(u64::MAX)) / 1_000;
        assert_eq!(fee.amount(), Amount::from(4 * per_dimension));
    }
}
