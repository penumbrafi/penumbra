//! brinance: test support for the `xx-bnbchain` client, shared by
//! `crates/core/component/ibc/tests/bnb_client.rs` and
//! `crates/core/app-tests/tests/bnb_client_e2e.rs` (included by path).
//!
//! Real data only, from `tests/data/bnb_chapel/` (see its README). Expected values (hashes,
//! state roots, storage values) are read from the recorded RPC responses, never recomputed
//! by the code under test.
#![allow(dead_code)]

use client_bnb::header::BscHeader;
use client_bnb::types::{ClientState, ConsensusState, FinalizedSegment, Header, MembershipProof};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const CHAIN_ID: u64 = 97;
pub const EPOCH: u64 = 1000;
/// Bootstrap trust root: E1-5, with the set announced at E1-1000 in force.
pub const TRUSTED: u64 = 143_479_995;
pub const PREV_EPOCH: u64 = 143_479_000;
pub const E1: u64 = 143_480_000;
pub const E2: u64 = 143_481_000;
pub const TARGET: u64 = 143_481_200;
/// Block of the recorded eth_getProof vector.
pub const PROOF_BLOCK: u64 = 143_481_838;
/// Seven consecutive epoch blocks after PROOF_BLOCK.
pub const EPOCHS7: [u64; 7] = [
    143_482_000,
    143_483_000,
    143_484_000,
    143_485_000,
    143_486_000,
    143_487_000,
    143_488_000,
];

pub fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("component")
        .join("ibc")
        .join("tests")
        .join("data")
        .join("bnb_chapel")
}

fn load(name: &str) -> Value {
    load_from("bnb_chapel", name)
}

/// Load `tests/data/{dir}/{name}` of the ibc crate.
pub fn load_from(dir: &str, name: &str) -> Value {
    // CARGO_MANIFEST_DIR is either crates/core/component/ibc or crates/core/app-tests;
    // resolve both to the same directory.
    let candidates = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(dir)
            .join(name),
        data_dir().join("..").join(dir).join(name),
    ];
    for p in candidates {
        if let Ok(s) = std::fs::read_to_string(&p) {
            return serde_json::from_str(&s).unwrap_or_else(|e| panic!("{p:?}: {e}"));
        }
    }
    panic!("fixture {name} not found");
}

pub fn hb(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string").trim_start_matches("0x");
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    hex::decode(s).expect("hex")
}

pub struct Chapel {
    pub by_num: BTreeMap<u64, Value>,
    pub getproof: Value,
}

impl Chapel {
    pub fn load() -> Self {
        let mut by_num = BTreeMap::new();
        let mut add = |h: &Value| {
            by_num.insert(client_bnb::rpc_json::number(h).unwrap(), h.clone());
        };
        for f in ["epoch_143480000.json", "epoch_143481000.json"] {
            let v = load(f);
            assert_eq!(v["chain_id"].as_u64(), Some(CHAIN_ID));
            add(&v["prev_epoch_header"]);
            v["headers"].as_array().unwrap().iter().for_each(&mut add);
        }
        for f in ["target_143481200.json", "headers_143481838_143488004.json"] {
            let v = load(f);
            assert_eq!(v["chain_id"].as_u64(), Some(CHAIN_ID));
            v["headers"].as_array().unwrap().iter().for_each(&mut add);
        }
        let getproof = load("getproof_wbnb_143481838.json");
        Self { by_num, getproof }
    }

    /// Raw RLP of header `n`, checked: keccak256(rlp) == recorded hash.
    pub fn rlp(&self, n: u64) -> Vec<u8> {
        let h = self
            .by_num
            .get(&n)
            .unwrap_or_else(|| panic!("header {n} not recorded"));
        client_bnb::rpc_json::header_rlp_checked(h).unwrap()
    }

    pub fn header(&self, n: u64) -> BscHeader {
        BscHeader::decode(&self.rlp(n)).unwrap()
    }

    pub fn ts_ms(&self, n: u64) -> u64 {
        self.header(n).timestamp_ms().unwrap()
    }

    /// Encoded validator set announced by epoch block `e`.
    pub fn set_bytes(&self, e: u64) -> Vec<u8> {
        self.header(e)
            .validator_section(EPOCH)
            .unwrap()
            .unwrap()
            .to_vec()
    }

    pub fn set_hash(&self, e: u64) -> Vec<u8> {
        client_bnb::keccak256(&self.set_bytes(e)).to_vec()
    }

    /// Headers needed after `head` (incl. head): up to the first one carrying
    /// Source = head, Target = head+1.
    pub fn finality_len(&self, head: u64) -> u64 {
        for n in head + 1..head + 12 {
            let Some(_) = self.by_num.get(&n) else { break };
            if let Some(a) = self.header(n).attestation(EPOCH).unwrap() {
                if a.data.source_number == head && a.data.target_number == head + 1 {
                    return n - head + 1;
                }
            }
        }
        panic!("no finalizing attestation for {head} recorded");
    }

    pub fn segment(&self, head: u64) -> FinalizedSegment {
        let len = self.finality_len(head);
        FinalizedSegment {
            headers: (head..head + len).map(|n| self.rlp(n)).collect(),
        }
    }

    /// Client state for Chapel with the given IBC handler address.
    pub fn client_state(&self, ibc_handler_address: [u8; 20]) -> ClientState {
        ClientState {
            chain_id: CHAIN_ID,
            ibc_handler_address: ibc_handler_address.to_vec(),
            latest_height: TRUSTED,
            trusting_period_secs: client_bnb::verify::proposed_trusting_period_secs(CHAIN_ID),
            max_clock_drift_secs: 15,
            frozen: false,
            fork_rules_version: client_bnb::fork::FORK_RULES_VERSION,
        }
    }

    /// Consensus state at TRUSTED (create-client trust root).
    pub fn bootstrap_consensus_state(&self) -> ConsensusState {
        let h = &self.by_num[&TRUSTED];
        let s = self.set_hash(PREV_EPOCH);
        ConsensusState {
            state_root: hb(&h["stateRoot"]),
            timestamp_ms: self.ts_ms(TRUSTED),
            active_validator_set_hash: s.clone(),
            announced_validator_set_hash: s,
        }
    }

    /// Update message trusted at `trusted` with the given (announced, active) sets.
    pub fn header_msg(
        &self,
        trusted: u64,
        announced: &[u8],
        active: &[u8],
        heads: &[u64],
    ) -> Header {
        Header {
            trusted_height: trusted,
            trusted_announced_validators: announced.to_vec(),
            trusted_active_validators: if announced == active {
                vec![]
            } else {
                active.to_vec()
            },
            segments: heads.iter().map(|h| self.segment(*h)).collect(),
        }
    }

    /// Step 1 of the catch-up: TRUSTED -> E1 (stops at the epoch block: partial catch-up).
    pub fn step1(&self) -> Header {
        let s0 = self.set_bytes(PREV_EPOCH);
        self.header_msg(TRUSTED, &s0, &s0, &[E1])
    }

    /// Step 2: E1 -> E2 -> TARGET. At E1 the set announced by E1 is not yet in force
    /// (switch at E1+40), so the active set is still the one announced at E1-1000.
    pub fn step2(&self) -> Header {
        self.header_msg(
            E1,
            &self.set_bytes(E1),
            &self.set_bytes(PREV_EPOCH),
            &[E2, TARGET],
        )
    }

    /// Step 3: TARGET -> PROOF_BLOCK (no epoch block in between; past E2's switch).
    pub fn step3(&self) -> Header {
        let s2 = self.set_bytes(E2);
        self.header_msg(TARGET, &s2, &s2, &[PROOF_BLOCK])
    }

    /// Seven epoch segments PROOF_BLOCK -> 143488000 (partial catch-up stopping at an epoch).
    /// The trusted sets at PROOF_BLOCK are both the set announced at E2.
    pub fn step7(&self) -> Header {
        let s2 = self.set_bytes(E2);
        self.header_msg(PROOF_BLOCK, &s2, &s2, &EPOCHS7)
    }

    /// One epoch segment PROOF_BLOCK -> 143482000.
    pub fn step1_epoch_after_proof_block(&self) -> Header {
        let s2 = self.set_bytes(E2);
        self.header_msg(PROOF_BLOCK, &s2, &s2, &EPOCHS7[..1])
    }

    /// A host time after every recorded header and inside the trusting period of TRUSTED.
    pub fn now_ms(&self) -> u64 {
        self.ts_ms(*self.by_num.keys().last().unwrap()) + 5_000
    }

    // ---- the eth_getProof vector (WBNB balanceOf, slot 3) ----

    pub fn wbnb(&self) -> [u8; 20] {
        hb(&self.getproof["token"]).try_into().unwrap()
    }
    pub fn getproof_state_root(&self) -> Vec<u8> {
        hb(&self.getproof["header"]["stateRoot"])
    }
    pub fn getproof_hash(&self) -> Vec<u8> {
        hb(&self.getproof["header"]["hash"])
    }
    /// (slot key, recorded storage value, proof) for storageProof[i].
    pub fn storage_entry(&self, i: usize) -> ([u8; 32], Vec<u8>, MembershipProof) {
        let p = &self.getproof["eth_getProof"];
        let sp = &p["storageProof"][i];
        let key: [u8; 32] = {
            let k = hb(&sp["key"]);
            let mut out = [0u8; 32];
            out[32 - k.len()..].copy_from_slice(&k);
            out
        };
        let proof = MembershipProof {
            account_proof: p["accountProof"]
                .as_array()
                .unwrap()
                .iter()
                .map(hb)
                .collect(),
            storage_proof: sp["proof"].as_array().unwrap().iter().map(hb).collect(),
        };
        (key, hb(&sp["value"]), proof)
    }
}

// ---- synthetic single-leaf tries (SYNTHETIC: not chain data) ----

fn hp_leaf(key: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![0x20];
    v.extend_from_slice(key);
    v
}

fn leaf(path_key: &[u8; 32], value_rlp: Vec<u8>) -> Vec<u8> {
    use client_bnb::rlp::{encode_bytes, encode_list};
    encode_list(&[encode_bytes(&hp_leaf(path_key)), encode_bytes(&value_rlp)])
}

/// A state trie holding one account (`handler`) whose storage trie holds one slot.
/// Returns (state_root, proof for (handler, slot)). `stored` is the 32-byte word;
/// `slot_in_trie` is the slot actually stored (differs from the queried slot for exclusion).
pub fn synthetic_state(
    handler: &[u8; 20],
    slot_in_trie: &[u8; 32],
    stored: &[u8; 32],
) -> ([u8; 32], MembershipProof) {
    use client_bnb::keccak256;
    use client_bnb::rlp::{encode_bytes, encode_list, encode_u64, encode_uint_bytes};
    let word = {
        let first = stored.iter().position(|b| *b != 0).unwrap_or(32);
        encode_uint_bytes(&stored[first..])
    };
    let storage_leaf = leaf(&keccak256(slot_in_trie), word);
    let storage_root = keccak256(&storage_leaf);
    let account = encode_list(&[
        encode_u64(1),
        encode_uint_bytes(&[]),
        encode_bytes(&storage_root),
        encode_bytes(&keccak256(b"")),
    ]);
    let account_leaf = leaf(&keccak256(handler), account);
    let state_root = keccak256(&account_leaf);
    (
        state_root,
        MembershipProof {
            account_proof: vec![account_leaf],
            storage_proof: vec![storage_leaf],
        },
    )
}

// ---- the Chapel Eureka v3.0.2 packet seq 2 vector (tests/data/bnb_chapel_eureka_seq2) ----

/// Real Chapel data: the solidity-ibc-eureka v3.0.2 ICS26Router at
/// `0x38A49D19e998ED7DFFA491e20D3E70d549EE4771` (client `client-0`, counterparty `xx-bnbchain-0`)
/// sent ICS-20 packet seq 2 in block 144767382. Recorded by
/// `brinance/vectors/bsc/chapel/eureka-seq2/fetch.py` (see that README): Parlia headers to create a
/// client at `trusted_height` and update it to `proof_block`, the router's `eth_getProof` for the
/// packet commitment slot at `proof_block`, and the SendPacket receipt.
pub struct EurekaSeq2 {
    /// Headers by number; `getproof` is the router's eth_getProof.
    pub chapel: Chapel,
    pub headers: Value,
    pub packet: Value,
}

pub const SEQ2_DIR: &str = "bnb_chapel_eureka_seq2";

impl EurekaSeq2 {
    pub fn load() -> Self {
        let headers = load_from(SEQ2_DIR, "headers.json");
        assert_eq!(headers["chain_id"].as_u64(), Some(CHAIN_ID));
        assert_eq!(headers["epoch_length"].as_u64(), Some(EPOCH));
        let mut by_num = BTreeMap::new();
        for h in headers["headers"].as_array().unwrap() {
            by_num.insert(client_bnb::rpc_json::number(h).unwrap(), h.clone());
        }
        let getproof = load_from(SEQ2_DIR, "getproof.json");
        let packet = load_from(SEQ2_DIR, "packet.json");
        assert_eq!(getproof["chain_id"].as_u64(), Some(CHAIN_ID));
        assert_eq!(packet["chain_id"].as_u64(), Some(CHAIN_ID));
        Self {
            chapel: Chapel { by_num, getproof },
            headers,
            packet,
        }
    }

    pub fn trusted(&self) -> u64 {
        self.headers["trusted_height"].as_u64().unwrap()
    }
    pub fn prev_epoch(&self) -> u64 {
        self.headers["prev_epoch"].as_u64().unwrap()
    }
    pub fn epochs(&self) -> Vec<u64> {
        self.headers["epochs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_u64().unwrap())
            .collect()
    }
    pub fn proof_block(&self) -> u64 {
        let n = self.headers["proof_block"].as_u64().unwrap();
        assert_eq!(self.chapel.getproof["block"].as_u64(), Some(n));
        n
    }
    pub fn packet_block(&self) -> u64 {
        self.packet["block"].as_u64().unwrap()
    }

    /// The ICS26Router proxy (the client's `ibc_handler_address`).
    pub fn router(&self) -> [u8; 20] {
        hb(&self.chapel.getproof["router"]).try_into().unwrap()
    }

    pub fn client_state(&self) -> ClientState {
        ClientState {
            latest_height: self.trusted(),
            ..self.chapel.client_state(self.router())
        }
    }

    /// Consensus state at the trust root E0-5: the set announced at E0-1000 is both the
    /// announced and the active set (its switch at E0-1000+40 is long past).
    pub fn bootstrap_consensus_state(&self) -> ConsensusState {
        let t = self.trusted();
        let s = self.chapel.set_hash(self.prev_epoch());
        ConsensusState {
            state_root: hb(&self.chapel.by_num[&t]["stateRoot"]),
            timestamp_ms: self.chapel.ts_ms(t),
            active_validator_set_hash: s.clone(),
            announced_validator_set_hash: s,
        }
    }

    /// One update from the trust root across every epoch block to the proof block.
    pub fn update(&self) -> Header {
        let s0 = self.chapel.set_bytes(self.prev_epoch());
        let mut heads = self.epochs();
        heads.push(self.proof_block());
        self.chapel.header_msg(self.trusted(), &s0, &s0, &heads)
    }

    /// A host time just after every recorded header.
    pub fn now_ms(&self) -> u64 {
        self.chapel.now_ms()
    }

    pub fn state_root(&self) -> Vec<u8> {
        hb(&self.chapel.getproof["header"]["stateRoot"])
    }

    /// (slot, stored word, proof) of the packet commitment.
    pub fn commitment_entry(&self) -> ([u8; 32], Vec<u8>, MembershipProof) {
        self.chapel.storage_entry(0)
    }

    /// The packet as emitted by the router's SendPacket event (decoded by the recorder;
    /// the tests bind it to chain state by recomputing the commitment).
    pub fn v2_packet(&self) -> penumbra_sdk_ibc::v2::Packet {
        json_packet(&self.packet["packet"])
    }
}

/// An IBC v2 packet from the recorders' decoded `Packet` JSON (Eureka field names).
pub fn json_packet(p: &Value) -> penumbra_sdk_ibc::v2::Packet {
    penumbra_sdk_ibc::v2::Packet {
        sequence: p["sequence"].as_u64().unwrap(),
        source_client: p["sourceClient"].as_str().unwrap().into(),
        destination_client: p["destClient"].as_str().unwrap().into(),
        timeout_timestamp: p["timeoutTimestamp"].as_u64().unwrap(),
        payloads: p["payloads"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pl| penumbra_sdk_ibc::v2::Payload {
                source_port: pl["sourcePort"].as_str().unwrap().into(),
                destination_port: pl["destPort"].as_str().unwrap().into(),
                version: pl["version"].as_str().unwrap().into(),
                encoding: pl["encoding"].as_str().unwrap().into(),
                value: hb(&pl["value"]),
            })
            .collect(),
    }
}

// ---- the anvil Eureka v3.0.2 router vector (tests/data/eureka_v3.0.2) ----

/// `brinance/vectors/eureka-v3.0.2/router_storage_proofs.json` (anvil, no Parlia).
pub fn anvil_router_vector() -> Value {
    load_from("eureka_v3.0.2", "router_storage_proofs.json")
}

/// The I3 membership proof for `slot` in the anvil vector's eth_getProof.
pub fn anvil_proof_for(v: &Value, slot: &[u8; 32]) -> MembershipProof {
    let g = &v["eth_getProof"];
    let sp = g["storageProof"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            let k = hb(&s["key"]);
            let mut out = [0u8; 32];
            out[32 - k.len()..].copy_from_slice(&k);
            out == *slot
        })
        .expect("slot in proof");
    MembershipProof {
        account_proof: g["accountProof"].as_array().unwrap().iter().map(hb).collect(),
        storage_proof: sp["proof"].as_array().unwrap().iter().map(hb).collect(),
    }
}
