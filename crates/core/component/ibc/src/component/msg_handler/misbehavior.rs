use anyhow::{Context, Result};
use async_trait::async_trait;
use cnidarium::{StateRead, StateWrite};
use ibc_types::core::client::events;
use ibc_types::core::client::{msgs::MsgSubmitMisbehaviour, ClientId};
use ibc_types::lightclients::tendermint::client_state::ClientState as TendermintClientState;
use ibc_types::lightclients::tendermint::header::Header as TendermintHeader;
use ibc_types::lightclients::tendermint::misbehaviour::Misbehaviour as TendermintMisbehavior;
use tendermint_light_client_verifier::{
    types::{TrustedBlockState, UntrustedBlockState},
    ProdVerifier, Verdict, Verifier,
};

use super::update_client::verify_header_validator_set;
use super::MsgHandler;
use crate::component::client::StateWriteExt as _;
use crate::component::light_client::{ClientKindRead as _, Dispatch, LightClientKind};
use crate::component::HostInterface;
use crate::component::{ics02_validation, ClientStateReadExt as _};

#[async_trait]
impl MsgHandler for MsgSubmitMisbehaviour {
    async fn check_stateless<H>(&self) -> Result<()> {
        match LightClientKind::from_misbehaviour_type_url(&self.misbehaviour.type_url)? {
            LightClientKind::Tendermint => {
                misbehavior_is_tendermint(self)?;
                let untrusted_misbehavior =
                    ics02_validation::get_tendermint_misbehavior(self.misbehaviour.clone())?;
                // audit M-3: the evidence is verified against the consensus states of the
                // client it names, so it may only freeze that client.
                ensure_misbehaviour_names_client(&self.client_id, &untrusted_misbehavior)?;
                // misbehavior must either contain equivocation or timestamp monotonicity violation
                if !misbehavior_equivocation_violation(&untrusted_misbehavior)
                    && !misbehavior_timestamp_monotonicity_violation(&untrusted_misbehavior)
                {
                    anyhow::bail!(
                        "misbehavior must either contain equivocation or timestamp monotonicity violation"
                    );
                }
            }
            // brinance: BNB Chain misbehaviour is verified statefully (`BnbLightClient`).
            LightClientKind::Bnb => {}
        }

        Ok(())
    }

    async fn try_execute<S: StateWrite, H, HI: HostInterface>(&self, mut state: S) -> Result<()> {
        tracing::debug!(msg = ?self);
        let message_kind =
            LightClientKind::from_misbehaviour_type_url(&self.misbehaviour.type_url)?;
        let kind = state.client_kind(&self.client_id).await?;
        anyhow::ensure!(
            kind == message_kind,
            "client {} is a {} client, the misbehaviour is for {}",
            self.client_id,
            kind.client_type(),
            message_kind.client_type()
        );

        let (kind, frozen_client) = Dispatch::check_misbehaviour::<S, HI>(
            &state,
            &self.client_id,
            self.misbehaviour.clone(),
        )
        .await?;
        state.put_client_state_any(&self.client_id, kind, frozen_client);

        state.record(
            events::ClientMisbehaviour {
                client_id: self.client_id.clone(),
                client_type: kind.client_type(),
            }
            .into(),
        );

        Ok(())
    }
}

/// Verify Tendermint misbehaviour evidence against the stored client and
/// return the frozen client state to store. Does not write.
pub(crate) async fn verify_tendermint_misbehaviour<S: StateRead, HI: HostInterface>(
    state: S,
    client_id: &ClientId,
    untrusted_misbehavior: &TendermintMisbehavior,
) -> Result<TendermintClientState> {
    // misbehavior must either contain equivocation or timestamp monotonicity violation
    if !misbehavior_equivocation_violation(untrusted_misbehavior)
        && !misbehavior_timestamp_monotonicity_violation(untrusted_misbehavior)
    {
        anyhow::bail!(
            "misbehavior must either contain equivocation or timestamp monotonicity violation"
        );
    }

    // audit M-3 (pre-existing upstream): the headers were verified against the consensus
    // states of `untrusted_misbehavior.client_id` but the client frozen is `client_id`, so any
    // client could be frozen with evidence about another (attacker-created) client. ibc-go
    // treats `MsgSubmitMisbehaviour.client_id` as authoritative; require the two to agree and
    // verify against `client_id` only.
    ensure_misbehaviour_names_client(client_id, untrusted_misbehavior)?;

    // verify that both headers verify for an update client on the last trusted header for
    // client_id
    state.get_client_type(client_id).await?;
    let client_state = state.get_client_state(client_id).await?;

    // NOTE: we are allowing expired clients here. it seems correct to allow expired clients to
    // be frozen on evidence of misbehavior.
    client_is_not_frozen(&client_state)?;

    let trusted_client_state = client_state;

    verify_misbehavior_header::<&S, HI>(
        &state,
        client_id,
        &untrusted_misbehavior.header1,
        &trusted_client_state,
    )
    .await?;
    verify_misbehavior_header::<&S, HI>(
        &state,
        client_id,
        &untrusted_misbehavior.header2,
        &trusted_client_state,
    )
    .await?;

    tracing::info!(?client_id, "received valid misbehavior evidence! freezing client");

    // freeze the client
    Ok(trusted_client_state.with_frozen_height(untrusted_misbehavior.header1.height()))
}

/// audit M-3: Tendermint misbehaviour may only freeze the client it carries evidence about.
fn ensure_misbehaviour_names_client(
    client_id: &ClientId,
    misbehaviour: &TendermintMisbehavior,
) -> Result<()> {
    anyhow::ensure!(
        misbehaviour.client_id == *client_id,
        "misbehaviour client id {} does not match the message client id {}",
        misbehaviour.client_id,
        client_id
    );
    Ok(())
}

fn client_is_not_frozen(client: &TendermintClientState) -> anyhow::Result<()> {
    if client.is_frozen() {
        Err(anyhow::anyhow!("client is frozen"))
    } else {
        Ok(())
    }
}

async fn verify_misbehavior_header<S: StateRead, HI: HostInterface>(
    state: S,
    client_id: &ClientId,
    mb_header: &TendermintHeader,
    trusted_client_state: &TendermintClientState,
) -> Result<()> {
    let trusted_height = mb_header.trusted_height;
    let last_trusted_consensus_state = state
        .get_verified_consensus_state(&trusted_height, &client_id)
        .await?;

    let trusted_height = trusted_height
        .revision_height()
        .try_into()
        .context("invalid header height")?;

    let trusted_validator_set =
        verify_header_validator_set(mb_header, &last_trusted_consensus_state)?;

    let trusted_state = TrustedBlockState {
        chain_id: &trusted_client_state.chain_id.clone().into(),
        header_time: last_trusted_consensus_state.timestamp,
        height: trusted_height,
        next_validators: trusted_validator_set,
        next_validators_hash: last_trusted_consensus_state.next_validators_hash,
    };

    let untrusted_state = UntrustedBlockState {
        signed_header: &mb_header.signed_header,
        validators: &mb_header.validator_set,
        next_validators: None,
    };

    let options = trusted_client_state.as_light_client_options()?;
    let verifier = ProdVerifier::default();

    let verdict = verifier.verify_misbehaviour_header(
        untrusted_state,
        trusted_state,
        &options,
        HI::get_block_timestamp(&state).await?,
    );

    match verdict {
        Verdict::Success => Ok(()),
        Verdict::NotEnoughTrust(voting_power_tally) => Err(anyhow::anyhow!(
            "not enough trust, voting power tally: {:?}",
            voting_power_tally
        )),
        Verdict::Invalid(detail) => Err(anyhow::anyhow!(
            "could not verify tendermint header: invalid: {:?}",
            detail
        )),
    }
}

fn misbehavior_equivocation_violation(misbehavior: &TendermintMisbehavior) -> bool {
    misbehavior.header1.height() == misbehavior.header2.height()
        && misbehavior.header1.signed_header.commit.block_id.hash
            != misbehavior.header2.signed_header.commit.block_id.hash
}

fn misbehavior_timestamp_monotonicity_violation(misbehavior: &TendermintMisbehavior) -> bool {
    misbehavior.header1.height() < misbehavior.header2.height()
        && misbehavior.header1.signed_header.header.time
            > misbehavior.header2.signed_header.header.time
}

fn misbehavior_is_tendermint(msg: &MsgSubmitMisbehaviour) -> Result<()> {
    if ics02_validation::is_tendermint_misbehavior(&msg.misbehaviour) {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "MsgSubmitMisbehaviour is not tendermint misbehavior"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::prelude::*;
    use ibc_types::core::client::msgs::MsgUpdateClient;
    use ibc_types::DomainType as _;
    use std::str::FromStr as _;

    use crate::component::app_handler::AppHandlerCheck;
    use ibc_types::core::channel::msgs::{
        MsgAcknowledgement, MsgChannelCloseConfirm, MsgChannelCloseInit, MsgChannelOpenAck,
        MsgChannelOpenConfirm, MsgChannelOpenInit, MsgChannelOpenTry, MsgRecvPacket, MsgTimeout,
    };

    /// `check_stateless` never calls the application.
    struct NoApp;

    #[async_trait]
    impl AppHandlerCheck for NoApp {
        async fn chan_open_init_check<S: StateRead>(_: S, _: &MsgChannelOpenInit) -> Result<()> {
            unreachable!()
        }
        async fn chan_open_try_check<S: StateRead>(_: S, _: &MsgChannelOpenTry) -> Result<()> {
            unreachable!()
        }
        async fn chan_open_ack_check<S: StateRead>(_: S, _: &MsgChannelOpenAck) -> Result<()> {
            unreachable!()
        }
        async fn chan_open_confirm_check<S: StateRead>(
            _: S,
            _: &MsgChannelOpenConfirm,
        ) -> Result<()> {
            unreachable!()
        }
        async fn chan_close_confirm_check<S: StateRead>(
            _: S,
            _: &MsgChannelCloseConfirm,
        ) -> Result<()> {
            unreachable!()
        }
        async fn chan_close_init_check<S: StateRead>(_: S, _: &MsgChannelCloseInit) -> Result<()> {
            unreachable!()
        }
        async fn recv_packet_check<S: StateRead>(_: S, _: &MsgRecvPacket) -> Result<()> {
            unreachable!()
        }
        async fn timeout_packet_check<S: StateRead>(_: S, _: &MsgTimeout) -> Result<()> {
            unreachable!()
        }
        async fn acknowledge_packet_check<S: StateRead>(
            _: S,
            _: &MsgAcknowledgement,
        ) -> Result<()> {
            unreachable!()
        }
    }

    fn header(fixture: &str) -> TendermintHeader {
        let raw = BASE64_STANDARD.decode(fixture.replace('\n', "")).unwrap();
        let msg = MsgUpdateClient::decode(raw.as_slice()).unwrap();
        ics02_validation::get_tendermint_header(msg.client_message).unwrap()
    }

    /// Real, commit-verified Stargaze headers (the upstream update fixtures), as misbehaviour
    /// evidence about `evidence_client`, submitted against `msg_client`.
    fn submit(evidence_client: &str, msg_client: &str) -> MsgSubmitMisbehaviour {
        let h1 = header(include_str!("../test/update_client_2.msg"));
        let h2 = header(include_str!("../test/update_client_1.msg"));
        let m = TendermintMisbehavior::new(ClientId::from_str(evidence_client).unwrap(), h1, h2)
            .expect("both headers carry valid commits");
        MsgSubmitMisbehaviour {
            client_id: ClientId::from_str(msg_client).unwrap(),
            misbehaviour: m.into(),
            signer: "relayer".to_string(),
        }
    }

    /// audit M-3: evidence about one client (e.g. an attacker-created `07-tendermint-7` with
    /// the victim's chain id and a validator set the attacker controls) must not freeze another
    /// (`07-tendermint-0`). Rejected statelessly, before any state is read.
    #[tokio::test]
    async fn misbehaviour_must_name_the_client_it_freezes() {
        let err = submit("07-tendermint-7", "07-tendermint-0")
            .check_stateless::<NoApp>()
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("does not match the message client id"),
            "M-3: misbehaviour about 07-tendermint-7 accepted against 07-tendermint-0: {err:#}"
        );

        // control: the same evidence naming the submitted client passes the id check (and
        // then fails the shape check: these two headers are not a real misbehaviour).
        let err = submit("07-tendermint-0", "07-tendermint-0")
            .check_stateless::<NoApp>()
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("equivocation"),
            "unexpected error: {err:#}"
        );
    }
}
