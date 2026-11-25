use penumbra_sdk_proto::core::component::ibc::v1 as pb;
use penumbra_sdk_proto::DomainType;
use serde::{Deserialize, Serialize};

/// Client types allowed by default: every compiled-in light client kind
/// (`component::LightClientKind::ALL`: Tendermint and the brinance BNB Chain client).
pub const DEFAULT_ALLOWED_CLIENT_TYPES: [&str; 2] = ["07-tendermint", "xx-bnbchain"];

/// Default bound on an outbound IBC v2 packet's lifetime: one day (ibc-go `MaxTimeoutDelta`,
/// and the value pd compiled in before it became a parameter).
pub const DEFAULT_MAX_TIMEOUT_DELTA_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "pb::IbcParameters", into = "pb::IbcParameters")]
pub struct IBCParameters {
    /// Whether IBC (forming connections, processing IBC packets) is enabled.
    pub ibc_enabled: bool,
    /// Whether inbound ICS-20 transfers are enabled
    pub inbound_ics20_transfers_enabled: bool,
    /// Whether outbound ICS-20 transfers are enabled
    pub outbound_ics20_transfers_enabled: bool,
    /// brinance: client types that may be created and used (ibc-go `AllowedClients`). A client
    /// whose type is not listed reports `ClientStatus::Unauthorized`. Empty: none.
    pub allowed_client_types: Vec<String>,
    /// brinance: an IBC v2 send requires `timeout <= block time + max_timeout_delta_secs`.
    pub max_timeout_delta_secs: u64,
}

impl IBCParameters {
    pub fn is_client_type_allowed(&self, client_type: &str) -> bool {
        self.allowed_client_types.iter().any(|t| t == client_type)
    }
}

impl DomainType for IBCParameters {
    type Proto = pb::IbcParameters;
}

impl TryFrom<pb::IbcParameters> for IBCParameters {
    type Error = anyhow::Error;

    fn try_from(msg: pb::IbcParameters) -> anyhow::Result<Self> {
        anyhow::ensure!(
            msg.max_timeout_delta_secs > 0,
            "IBC max_timeout_delta_secs must be positive"
        );
        Ok(IBCParameters {
            ibc_enabled: msg.ibc_enabled,
            inbound_ics20_transfers_enabled: msg.inbound_ics20_transfers_enabled,
            outbound_ics20_transfers_enabled: msg.outbound_ics20_transfers_enabled,
            allowed_client_types: msg.allowed_client_types,
            max_timeout_delta_secs: msg.max_timeout_delta_secs,
        })
    }
}

impl From<IBCParameters> for pb::IbcParameters {
    fn from(params: IBCParameters) -> Self {
        pb::IbcParameters {
            ibc_enabled: params.ibc_enabled,
            inbound_ics20_transfers_enabled: params.inbound_ics20_transfers_enabled,
            outbound_ics20_transfers_enabled: params.outbound_ics20_transfers_enabled,
            allowed_client_types: params.allowed_client_types,
            max_timeout_delta_secs: params.max_timeout_delta_secs,
        }
    }
}

impl Default for IBCParameters {
    fn default() -> Self {
        Self {
            ibc_enabled: true,
            inbound_ics20_transfers_enabled: true,
            outbound_ics20_transfers_enabled: true,
            allowed_client_types: DEFAULT_ALLOWED_CLIENT_TYPES
                .iter()
                .map(|t| t.to_string())
                .collect(),
            max_timeout_delta_secs: DEFAULT_MAX_TIMEOUT_DELTA_SECS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_allow_the_compiled_in_client_types_and_one_day_timeouts() {
        let p = IBCParameters::default();
        assert_eq!(
            p.allowed_client_types,
            vec!["07-tendermint".to_string(), "xx-bnbchain".to_string()]
        );
        // ibc-go `MaxTimeoutDelta` default, and the old compiled-in value.
        assert_eq!(p.max_timeout_delta_secs, 24 * 60 * 60);
        assert!(p.is_client_type_allowed("xx-bnbchain"));
        assert!(!p.is_client_type_allowed("08-wasm"));
    }

    #[test]
    fn params_round_trip_through_proto_and_json() {
        let p = IBCParameters {
            allowed_client_types: vec!["xx-bnbchain".into()],
            max_timeout_delta_secs: 3600,
            ..Default::default()
        };
        let proto: pb::IbcParameters = p.clone().into();
        assert_eq!(proto.allowed_client_types, vec!["xx-bnbchain".to_string()]);
        assert_eq!(proto.max_timeout_delta_secs, 3600);
        assert_eq!(IBCParameters::try_from(proto).unwrap(), p);
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<IBCParameters>(&json).unwrap(), p);
    }

    #[test]
    fn zero_max_timeout_delta_is_rejected() {
        let proto = pb::IbcParameters {
            max_timeout_delta_secs: 0,
            ..IBCParameters::default().into()
        };
        assert!(IBCParameters::try_from(proto).is_err());
    }
}
