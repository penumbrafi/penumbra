//! Sending IBC v2 packets. There is deliberately no relayer-style
//! `MsgSendPacket` action: an `IbcRelay` action carries no value balance, so a
//! generic send with a `transfer` payload would commit a packet the
//! counterparty mints against with nothing escrowed. Value-carrying actions
//! (`Ics20Withdrawal` with a source client) call these traits directly.

use anyhow::{Context, Result};
use async_trait::async_trait;
use cnidarium::{StateRead, StateWrite};
use ibc_types::core::client::ClientId;
use tendermint::Time;

use crate::{
    component::{client::ClientStatus, light_client::Dispatch},
    v2::{
        commitment::commit_packet,
        Packet, Payload,
    },
};

use super::{
    events,
    proof::unix_seconds,
    state::{StateReadExt as _, StateWriteExt as _},
};

#[async_trait]
pub trait SendPacketV2Read: StateRead {
    /// Everything that can fail about a send, without writing.
    async fn send_packet_v2_check(
        &self,
        source_client: &ClientId,
        timeout_timestamp: u64,
        payload: &Payload,
        now: Time,
    ) -> Result<()> {
        payload.validate_basic()?;
        let counterparty = self
            .get_counterparty(source_client.as_str())
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("client {source_client} has no registered counterparty")
            })?;
        anyhow::ensure!(
            self.get_next_sequence_send_v2(source_client.as_str())
                .await?
                != 0,
            "client {source_client} has no send sequence"
        );

        // Through the light client of whatever kind `source_client` is.
        match Dispatch::status(self, source_client, now).await? {
            ClientStatus::Active => {}
            ClientStatus::Frozen => anyhow::bail!("client {source_client} is frozen"),
            ClientStatus::Expired => anyhow::bail!("client {source_client} is expired"),
            status => anyhow::bail!("client {source_client} is {status}"),
        }
        let latest_height = Dispatch::latest_height(self, source_client).await?;
        let latest_consensus_timestamp =
            Dispatch::consensus_timestamp(self, source_client, &latest_height).await?;

        // ibc-go `sendPacket`: now < timeout <= now + MaxTimeoutDelta, and the
        // packet must not already be timed out on the counterparty as far as
        // our client knows.
        let now_secs = unix_seconds(now);
        anyhow::ensure!(
            timeout_timestamp > now_secs,
            "timeout {timeout_timestamp} is not after the current block time {now_secs}"
        );
        // brinance: IBC parameter `max_timeout_delta_secs` (was a compiled-in one day).
        let max_delta = {
            use crate::component::view::StateReadExt as _;
            self.get_ibc_params().await?.max_timeout_delta_secs
        };
        anyhow::ensure!(
            timeout_timestamp <= now_secs.saturating_add(max_delta),
            "timeout {timeout_timestamp} is more than {max_delta}s after the current block time {now_secs}"
        );
        let counterparty_secs = unix_seconds(latest_consensus_timestamp);
        anyhow::ensure!(
            timeout_timestamp > counterparty_secs,
            "timeout {timeout_timestamp} is not after the counterparty's latest timestamp {counterparty_secs}"
        );
        let _ = counterparty;
        Ok(())
    }
}

impl<T: StateRead + ?Sized> SendPacketV2Read for T {}

#[async_trait]
pub trait SendPacketV2Write: StateWrite {
    /// Assign the sequence, store the commitment and emit `send_packet`.
    /// Assumes `send_packet_v2_check` passed.
    async fn send_packet_v2_execute(
        &mut self,
        source_client: &ClientId,
        timeout_timestamp: u64,
        payload: Payload,
    ) -> Result<Packet> {
        let counterparty = self
            .get_counterparty(source_client.as_str())
            .await?
            .context("counterparty must be registered (checked)")?;
        let sequence = self
            .get_next_sequence_send_v2(source_client.as_str())
            .await?;
        anyhow::ensure!(sequence != 0, "send sequence not initialised");
        self.put_next_sequence_send_v2(source_client.as_str(), sequence + 1);

        let packet = Packet {
            sequence,
            source_client: source_client.to_string(),
            destination_client: counterparty.client_id,
            timeout_timestamp,
            payloads: vec![payload],
        };
        self.put_packet_commitment_v2(source_client.as_str(), sequence, commit_packet(&packet));
        self.record(events::send_packet(&packet));
        Ok(packet)
    }
}

impl<T: StateWrite + ?Sized> SendPacketV2Write for T {}
