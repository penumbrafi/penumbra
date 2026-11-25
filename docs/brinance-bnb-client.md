# brinance: BNB Chain light client in `pd` (seam analysis, M2)

Agent 2, brinance M2. Base: penumbra `main` `47334d934` (`v2.1.1-5`), branch `brinance/bnb-client`.
Verification logic lives in one place, the `client-bnb` crate (`/client-bnb-rs` in the brinance
repo, used here as a path dependency). This crate only adds storage, dispatch and message
plumbing. Interface references (I3, I4, I6) are to `brinance/spec/interfaces.md` (frozen v1).

## 1. How `pd` dispatches IBC clients today

There is no dispatch. Every handler assumes ICS-07 Tendermint.

| Seam | Where (at `47334d934`) | What it hardcodes |
| --- | --- | --- |
| Create client | `component/msg_handler/create_client.rs:17-20,32-44` | `check_stateless` accepts only Tendermint client/consensus type URLs; client id from `tendermint::client_type()` |
| Update client | `msg_handler/update_client.rs:27-160` | header must be `/ibc.lightclients.tendermint.v1.Header`; `ProdVerifier`; event `client_type` hardcoded (`:147`) |
| Misbehaviour | `msg_handler/misbehavior.rs:22-95` | Tendermint misbehaviour only; freezes via `with_frozen_height` |
| Upgrade client | `msg_handler/upgrade_client.rs` | Tendermint only (upgrade path proofs) |
| Any decode | `component/ics02_validation.rs:17-81` | `is_tendermint_*` / `get_tendermint_*` by type URL |
| Client state storage | `component/client.rs:202-214` (`put_client`), `:260-268` (`get_client_state`) | stores `ClientTypePath` = `07-tendermint`; reads `ClientStatePath` as `TendermintClientState`. On disk the value is a protobuf `Any` (`DomainType::Proto = Any` for both Tendermint states), so the type URL of any stored client is readable without the Tendermint decoder |
| Consensus state storage | `client.rs:151-195` (`put_verified_consensus_state`), `:347-360` (`get_verified_consensus_state`) | key `ibc-data/clients/{id}/consensusStates/{rev}-{h}`; plus processed time/height (`state_key::client_processed_*`) and `penumbra_verified_heights/{id}/verified_heights`, all keyed by IBC `Height` and type-independent except the value type |
| Next state / freeze on conflict | `client.rs:62-142` (`next_tendermint_state`) | Tendermint header → state; freezes on conflicting consensus state at an existing height and on non-monotonic time against neighbours |
| Status | `client.rs:270-329` (`get_client_status`) | Active / Frozen / Expired via Tendermint `expired(elapsed)` |
| Packet proofs | `component/proof_verification.rs:302-431` (`PacketProofVerifier`: recv `:304`, ack `:337`, timeout seq `:370`, timeout absence `:398`), `:438-482` (`get_trusted_client_and_consensus_state`) | ICS-23 `MerkleProof` against `consensus_state.root` with `proof_specs`; frozen check; `verify_height`; delay check via `TendermintClientState::verify_delay_passed` |
| Handshake proofs | `proof_verification.rs:183-224` (channel), `:226-300` (connection, client state, consensus state) | ICS-23 against a Tendermint root |
| Counterparty's view of Penumbra | `ics02_validation.rs:85-139` (`validate_penumbra_sdk_client_state`), called from `connection_open_try.rs:56,219` and `connection_open_ack.rs:47,213`; `try_into::<TendermintClientState>` at `connection_open_try.rs:122-123`, `connection_open_ack.rs:119-120` | the counterparty's client of Penumbra must be a Tendermint client state with Penumbra's chain id, proof specs and trust level |
| Send-packet checks | `component/packet.rs:131-162` | Tendermint client: frozen / expired / timeout height and timestamp against the latest consensus state |
| Timeout handler | `msg_handler/timeout.rs:64-77` | Tendermint latest consensus state timestamp for the "timed out" check |
| Client enumeration | `rpc/client_query.rs:97` and `core/app/src/server/info.rs:352` | assumes every client id is `07-tendermint-{n}` |
| Recovery / governance freeze | `client_recovery.rs:150-165`, `governance/src/component/view.rs:916-935`, `core/app/src/action_handler/actions/submit.rs:210-225` | Tendermint only (regex `^07-tendermint-\d+$`) |
| pcli | `bin/pcli/src/command/tx.rs:1257`, `command/query/ibc_query.rs` | decodes the channel's client as Tendermint |
| Classic IBC proof bytes | ibc-types 0.15.1 `core-channel/src/msgs/{recv_packet,acknowledgement,timeout}.rs:42,76,42` | proof bytes are decoded as `ibc.core.commitment.v1.MerkleProof` **before** any client code runs |

## 2. The spike's `LightClient` trait (`penumbra-ibcv2-spike` `6afcc4183`, `component/light_client.rs`)

What it is: `enum LightClientKind { Tendermint }` resolved from the stored client-state type URL
(`ClientKindRead::client_kind`), and `trait LightClient { const KIND; verify_header;
check_misbehaviour; status; verify_membership(proof: &MerkleProof, path: &[Vec<u8>], value);
verify_non_membership; consensus_timestamp }` with static async methods generic over
`S: StateRead`, dispatched by `match`. Its Tendermint impl calls `verify_tendermint_update` /
`verify_tendermint_misbehaviour`, which exist only after the spike's refactor of the v1
handlers. Only the v2 handlers and v2 proof checks go through it; the classic connection and
channel handlers stay Tendermint-only.

**Superseded on `brinance/ibc-v2` (spike merged):** the BNB client is now `BnbLightClient`, a
second implementation of the spike's `LightClient` trait (`component/bnb.rs`), and there is one
`LightClientKind` / `ClientKindRead` (`component/light_client.rs`). `UpdateClient`,
`SubmitMisbehaviour`, client status and IBC v2 proofs dispatch through `light_client::Dispatch`;
the classic BNB arms in the channel/connection/packet handlers call `BnbLightClient`'s trait
methods with the merkle path `[counterparty prefix, ICS-24 path]`. To fit the BNB update rules,
`verify_header` returns `UpdateOutcome { Update, Duplicate, Freeze }` instead of
`VerifiedUpdate`. The counterparty path → EVM storage slot mapping lives only in
`component/bnb/commitment_layout.rs` (yui I4 v1 for classic paths; Eureka v2 = I4 v2 via
`client_bnb::membership::{single_key, verify_*_with(CommitmentLayout::EurekaV2)}`: a BNB client
pairs only under the prefix `[""]`, so a v2 path is the one-element bare key; checked against the
anvil router vector and the real Chapel router packet seq 2, see `tests/bnb_client.rs` and
`app-tests/tests/bnb_eureka_chapel_e2e.rs`). The ICS-23 envelope (point 1 below) carries the BNB proof on both paths.

Original decision (bnb-client branch): port the kind enum and the type-URL dispatch
(`LightClientKind`, `client_kind`), not the trait. The BNB client is a module of free async functions with the trait's method set
(`component/bnb.rs`). Reasons:

1. The trait's membership signature is ICS-23 shaped: an ICS-23 `MerkleProof` and a path that
   already carries the counterparty prefix. The BNB client needs the bare ICS-24 path (I4 hashes
   it into the slot) and an EVM account + storage proof. Porting the trait would mean changing
   that signature for both kinds.
2. Routing Tendermint through the trait needs the spike's refactor of `update_client.rs` and
   `misbehavior.rs` into free functions. That is churn in consensus-critical Tendermint code with
   no functional gain for v1, and every changed line is a rebase conflict with upstream.
3. With one non-Tendermint kind, a `match` at each seam is the smallest change. The Tendermint
   branch of every seam is the existing code, unchanged. If the spike lands upstream, the BNB
   functions map 1:1 onto a trait impl.

## 3. Design of the BNB client type

### Identifiers (new in I3/I6, need agreement)

- ICS-02 client type **`xx-bnbchain`**, client ids `xx-bnbchain-{n}` (Penumbra's shared client
  counter). Not `08-…` (ibc-go's wasm number) and not `xx-parlia` (datachainlab parlia-elc, whose
  messages differ). ibc-types requires client ids of at least 9 characters
  (`validate_client_identifier`), so a type shorter than 7 characters fails for counters 0–9.
- Protobuf package `brinance.lightclients.bnb.v1`, type URLs
  `/brinance.lightclients.bnb.v1.{ClientState,ConsensusState,Header,Misbehaviour,MembershipProof}`.
  Schema: `client-bnb-rs/proto/brinance/lightclients/bnb/v1/bnb.proto`, checked against the prost
  structs byte for byte by `client-bnb-rs/tests/proto_schema.rs`. Not added to Penumbra's
  generated `penumbra-sdk-proto` (avoids regenerating the whole proto crate); the prost structs in
  `client-bnb` are the single source.

### Storage

- `ibc-data/clientType/{id}` = `xx-bnbchain` (same key as Tendermint).
- `ibc-data/clients/{id}/clientState` = `Any { type_url: …ClientState, value }`, the same
  encoding the Tendermint client gets. Existing Tendermint readers fail closed on it (type URL
  mismatch), so a BNB client can never be used through a Tendermint code path by mistake.
- Consensus states at `ibc-data/clients/{id}/consensusStates/0-{h}` as `Any`, `h` = BSC block
  number, revision 0. The processed time/height and verified-heights bookkeeping is shared with
  Tendermint (factored into one function), so the delay check and the consensus-state RPCs work
  unchanged.
- Dispatch key: the type URL of the stored client state (`client_kind`). The message type URL
  picks the handler branch; the BNB branch then requires the stored client to be BNB.

### Handlers

- **Create**: client and consensus state must both be BNB. Checks: known chain id (fork table),
  `fork_rules_version` equals the compiled one, handler address 20 bytes, not frozen,
  `0 < trusting_period`, `latest_height > 0`, state root 32 bytes, both set hashes 32 bytes.
  The consensus state is stored at `latest_height` (the bootstrap trust root comes from whoever
  creates the client and is checked by the counterparty's pin, I6).
- **Update**: status must be Active (not frozen, not expired against the latest consensus
  state); trusted consensus state = the one stored at `header.trusted_height`;
  `client_bnb::verify::verify_header(cs, trusted, header, now_ms)` with `now_ms` = Penumbra block
  time. Partial catch-up is native (any epoch segment is a valid end). If a consensus state is
  already stored at the new height: identical → no-op, different → **freeze**
  (`on_existing_height`). Out-of-order updates must keep timestamps strictly monotonic against the
  stored neighbours, otherwise **freeze** (same rule as `next_tendermint_state`).
  `latest_height = max(latest, new)`.
- **Misbehaviour**: `client_bnb::misbehaviour::verify_misbehaviour` with the stored consensus
  states at each header's `trusted_height`; on success freeze. Expired clients may be frozen
  (same as Tendermint).
- **Status**: Frozen if `frozen`; Expired if `now_ms ≥ latest.timestamp_ms + trusting_period`
  (the same strict bound `verify_header` applies); else Active.
- **Upgrade / recovery**: not supported for BNB (fail closed: the Tendermint decode rejects it).
  A BNB fork table change is a Penumbra upgrade (`FORK_RULES_VERSION`).

### Proofs (I3, I4)

- **Envelope**: classic IBC messages decode proof bytes as an ICS-23 `MerkleProof` first, so a
  BNB `MembershipProof` travels as exactly one `CommitmentProof.exist` with
  `key = "/brinance.lightclients.bnb.v1.MembershipProof"` and `value = MembershipProof` bytes,
  `leaf` unset, `path` empty (`client-bnb-rs/src/envelope.rs`). Anything else is rejected.
- **Height**: the consensus state at BSC height `h` holds `stateRoot` of block `h`, so
  `proof_height = h` and the relayer calls `eth_getProof` at block `h`. No +1 offset (unlike
  CometBFT).
- **Path**: the bare ICS-24 path string (`commitments/ports/{p}/channels/{c}/sequences/{s}`,
  `acks/…`, `receipts/…`, `connections/{id}`, `channelEnds/ports/{p}/channels/{c}`), hashed into
  the I4 slot `keccak256(abi.encode(keccak256(path), COMMITMENTS_SLOT))` under
  `ibc_handler_address`'s storage root. The connection's counterparty `MerklePrefix` is not part
  of the slot. It must equal `ibc` (yui's commitment prefix), else the proof is rejected (fail
  closed). UNVERIFIED: yui v0.3.40 `getCommitmentPrefix()` = `ibc` (Agent 3 to confirm).
- **Membership**: stored word = `keccak256(value)`, `value` = the commitment bytes Penumbra
  already computes (`commit_packet`, `commit_acknowledgement`, encoded channel/connection end).
- **Non-membership** (unordered timeout): storage exclusion proof for the receipt slot.
- Ordered-channel timeout (next-sequence-recv) is rejected for BNB: I6 has one unordered channel,
  and yui's next-sequence layout is not in I4.
- Frozen client: every proof is rejected. Expired client: proofs are still accepted against
  already-verified consensus states (same as Tendermint, which does not check expiry for proofs;
  `proof_verification.rs:444`). The delay check runs as for Tendermint (I6 `delay_period = 0`).

### Packet send / timeout

- Send (`packet.rs`): frozen / expired / `timeout_height` and `timeout_timestamp` checked against
  the BNB client's latest height and `timestamp_ms × 10^6` ns.
- Timeout handler: "has the packet timed out" is judged at `proof_height` with the BNB time of
  the consensus state at that height (ICS-04). The Tendermint branch upstream uses the *latest*
  consensus state's time with the proof height (`msg_handler/timeout.rs`, pre-existing, left
  unchanged): an absence proof at an old height plus a newer latest time can refund a packet the
  counterparty later receives. Reported, not changed here.

### Connection handshake (counterparty's view of Penumbra)

On BNB, Penumbra is tracked by Agent 1's SP1 client, not a Tendermint client.
`validate_penumbra_sdk_client_state` and the `TendermintClientState` conversions in
ConnOpenTry/Ack cannot accept it. For a connection whose local client is BNB:

- the connection-end proof is verified with the BNB client (I4 path `connections/{id}`);
- the counterparty's client state and consensus state of Penumbra are **not** validated or
  proven. **Trust assumption** (mirrors I6's `IBCConnectionSelfStateNoValidation` on BNB):
  Penumbra does not check BNB's client of Penumbra during the handshake. BNB-side funds are gated
  by the app's client-id pins; Penumbra-side vouchers are only as good as the pinned BNB escrow.
  Needs Agent 1's client-state type URL/encoding to close.

## 4. Not checked against real data (UNVERIFIED)

- yui stores `keccak256(value)` for connection/channel ends with the same protobuf bytes Penumbra
  computes (`ConnectionEnd::encode_vec`, `ChannelEnd::encode_vec`).
- yui's commitment prefix is `ibc`.
- I4 with a bytes32 mapping key (the IBC case): the recorded storage proof is the WBNB
  `balanceOf` mapping (address key, slot 3). The pd test verifies that slot through pd storage
  and dispatch, but no real IBC commitment slot exists on Chapel yet.

## 5. Status (M2) and known gaps

Implemented: create, update (partial catch-up), misbehaviour, status, packet recv / ack /
unordered timeout, send-packet checks, timeout handler, channel and connection handshake proofs,
`client_states` / `consensus_states` queries for BNB clients.

Tests: `crates/core/component/ibc/tests/bnb_client.rs` (handlers on a `StateDelta`) and
`crates/core/app-tests/tests/bnb_client_e2e.rs` (real Penumbra transactions on the
mock-consensus node). Fixtures: `crates/core/component/ibc/tests/data/bnb_chapel/`.

Penumbra transaction size of a `MsgUpdateClient` on real Chapel headers (measured in
`bnb_client_e2e_chapel`, both executed): **1 epoch segment = 4180 B, 7 epoch segments =
24039 B**; `MAX_TRANSACTION_SIZE_BYTES` = 98304, the old-mempool 30 KiB figure is 30720.

Not supported for BNB clients (all fail closed):
- `MsgUpgradeClient`, governance client recovery (`client_recovery.rs`, `07-tendermint` regex).
- Governance `FreezeIbcClient` / `UnfreezeIbcClient` proposals (`governance/src/component/view.rs:916-935`,
  `app/src/action_handler/actions/submit.rs:210-225` decode Tendermint): there is no
  governance freeze for a BNB client yet.
- Ordered channels (timeout via next-sequence-recv).
- `pcli` IBC queries and the withdrawal path that reads the channel's client state
  (`pcli/src/command/tx.rs:1257`) decode Tendermint; a pcli withdrawal over a BNB channel needs
  that changed (M3).

Build note: `crates/bin/pmonitor` is excluded from the workspace (its dependency
`process-compose-openapi-client` 1.40.1 does not resolve from crates.io).
