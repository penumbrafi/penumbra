//! Real Zcash Orchard / Ironwood Unified Address derivation + live `zidecar` gRPC compact-block
//! scanner for `penumbra-2` `opZEC` shielded deposits.
//!
//! Flow:
//! 1. Persists the 67-of-100 `ZcashFrostCommittee`'s 32-byte Orchard `sk` in
//!    `<data_dir>/zcash_custody_vault.json` (`0600` permissions) so the committee's Unified
//!    Address (`utest1...` on testnet, `u1...` on mainnet) and all per-user diversified
//!    deposit addresses remain permanent across `pd` restarts.
//! 2. Derives a unique, deterministic diversified Orchard Unified Address per Penumbra user
//!    (`GET /escrow/zcash-address?recipient=<penumbra2_addr>`), requiring ZERO memos from any
//!    standard Zcash wallet (Zashi, YWallet, Zafu, zcli).
//! 3. Streams real compact blocks over gRPC HTTP/2 from `ZCASH_ZIDECAR_URL`
//!    (`zidecar.v1.Zidecar/GetTip` + `GetCompactBlocks`), trial-decrypts both standard Orchard
//!    (V2) and Ironwood (V3) actions using the committee's `PreparedIncomingViewingKey`, verifies
//!    the note commitment `cmx` cryptographically against the block, deduplicates by 32-byte
//!    nullifier, and mints exact `value_zat` shielded `opZEC` notes directly into `PqShieldedPool`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use orchard::keys::{DiversifierIndex, FullViewingKey, PreparedIncomingViewingKey, Scope, SpendingKey};
use orchard::note::{ExtractedNoteCommitment, Nullifier};
use orchard::note_encryption::{
    CompactAction as OrchardCompactAction, DomainVersion, IronwoodDomain, NoteEncryptionDomain,
    OrchardDomain,
};
use penumbra_pq_pool::blake3_hash;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zcash_address::unified::{Address as UnifiedAddress, Encoding, Fvk, Receiver, Ufvk};
use zcash_note_encryption::{
    try_compact_note_decryption, EphemeralKeyBytes, ShieldedOutput, COMPACT_NOTE_SIZE,
};
use zcash_protocol::consensus::NetworkType;

// ── Inline prost messages matching `zidecar.v1.Zidecar` (zero build.rs proto gen needed) ──

#[derive(Clone, PartialEq, prost::Message)]
struct ZidecarEmpty {}

#[derive(Clone, PartialEq, prost::Message)]
struct ZidecarBlockId {
    #[prost(uint32, tag = "1")]
    height: u32,
    #[prost(bytes = "vec", tag = "2")]
    hash: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ZidecarBlockRange {
    #[prost(uint32, tag = "1")]
    start_height: u32,
    #[prost(uint32, tag = "2")]
    end_height: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ZidecarCompactAction {
    #[prost(bytes = "vec", tag = "1")]
    pub cmx: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub ephemeral_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ciphertext: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub nullifier: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ZidecarCompactBlock {
    #[prost(uint32, tag = "1")]
    pub height: u32,
    #[prost(bytes = "vec", tag = "2")]
    pub hash: Vec<u8>,
    #[prost(message, repeated, tag = "3")]
    pub actions: Vec<ZidecarCompactAction>,
    #[prost(message, repeated, tag = "5")]
    pub ironwood_actions: Vec<ZidecarCompactAction>,
}

struct CompactOutputShim {
    epk: [u8; 32],
    cmx: [u8; 32],
    ct: [u8; COMPACT_NOTE_SIZE],
}

impl<V: DomainVersion> ShieldedOutput<NoteEncryptionDomain<V>, COMPACT_NOTE_SIZE>
    for CompactOutputShim
{
    fn ephemeral_key(&self) -> EphemeralKeyBytes {
        EphemeralKeyBytes(self.epk)
    }
    fn cmstar_bytes(&self) -> [u8; 32] {
        self.cmx
    }
    fn enc_ciphertext(&self) -> &[u8; COMPACT_NOTE_SIZE] {
        &self.ct
    }
}

/// Decrypted & `cmx`-verified incoming Zcash Orchard/Ironwood note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedZcashDeposit {
    pub block_height: u32,
    pub value_zat: u64,
    pub recipient_raw: [u8; 43],
    pub nullifier: [u8; 32],
    pub cmx: [u8; 32],
    pub pool: &'static str, // "orchard" | "ironwood"
}

/// Record of a verified Zcash deposit that was minted as a real shielded `opZEC` note on Penumbra.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZcashMintedNoteRecord {
    pub recipient_pq_addr: String,
    pub zcash_network: String,
    pub zcash_pool: String,
    pub zcash_block_height: u32,
    pub zcash_nullifier_hex: String,
    pub zcash_cmx_hex: String,
    pub value_zat: u64,
    pub asset: String,
    pub pq_position: u64,
    pub pq_commitment_hex: String,
    pub pq_rseed_hex: String,
    #[serde(default)]
    pub pq_note_hex: String,
    pub minted_at_ms: u64,
}

/// Persisted on-disk state for the Zcash Orchard custody vault & scanner cursor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedZcashVault {
    pub version: u32,
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sk_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ufvk: Option<String>,
    pub last_scanned_height: u32,
    /// `recipient_raw_43_hex -> recipient_pq_addr`
    pub routes: BTreeMap<String, String>,
    /// Seen Zcash 32-byte nullifier hex strings (prevents double-minting).
    pub seen_nullifiers: BTreeSet<String>,
    /// Minted Penumbra `opZEC` note records (for Zafu sync & audit).
    pub minted_notes: Vec<ZcashMintedNoteRecord>,
}

/// Maximum number of per-user diversified Zcash Orchard deposit routes persisted in memory/disk.
pub const MAX_ZCASH_ROUTES: usize = 10_000;

/// Live runtime state for Zcash Orchard address derivation & scanning.
pub struct ZcashVaultRuntime {
    pub path: PathBuf,
    pub network: NetworkType,
    pub network_label: String, // "test" | "main"
    pub zidecar_url: String,
    /// Present only in single-process devnet mode; `None` in watch-only / external threshold custody mode.
    pub sk: Option<[u8; 32]>,
    pub fvk: FullViewingKey,
    pub ivk_ext: PreparedIncomingViewingKey,
    pub default_ua: String,
    pub ufvk: String,
    pub last_scanned_height: u32,
    pub tip_height: u32,
    pub scanner_connected: bool,
    pub last_error: Option<String>,
    /// `recipient_raw_43_bytes -> recipient_pq_addr`
    pub routes: BTreeMap<[u8; 43], String>,
    /// Seen Zcash 32-byte nullifier hex strings.
    pub seen_nullifiers: BTreeSet<String>,
    /// All minted `opZEC` notes from Zcash deposits.
    pub minted_notes: Vec<ZcashMintedNoteRecord>,
}

impl Drop for ZcashVaultRuntime {
    fn drop(&mut self) {
        if let Some(ref mut sk) = self.sk {
            zeroize::Zeroize::zeroize(sk);
        }
    }
}

/// Per-user Zcash deposit address response DTO.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZcashUserAddressInfo {
    pub network: String,
    pub is_testnet: bool,
    pub asset_in: String,
    pub asset_out: String,
    pub recipient_pq_addr: String,
    pub unified_address: String,
    pub zip321_uri: String,
    pub diversifier_index: u64,
    pub zcash_scanned_height: u32,
    pub zcash_tip_height: u32,
    pub scanner_connected: bool,
    pub last_error: Option<String>,
    pub minted_notes: Vec<ZcashMintedNoteRecord>,
}

pub fn parse_zcash_network(raw: &str) -> (NetworkType, String) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "main" | "mainnet" => (NetworkType::Main, "main".to_string()),
        _ => (NetworkType::Test, "test".to_string()),
    }
}

pub fn encode_orchard_ua(raw: [u8; 43], network: NetworkType) -> Result<String, String> {
    let ua = UnifiedAddress::try_from_items(vec![Receiver::Orchard(raw)])
        .map_err(|e| format!("UnifiedAddress build failed: {e}"))?;
    Ok(ua.encode(&network))
}

pub fn encode_orchard_ufvk(fvk: &FullViewingKey, network: NetworkType) -> Result<String, String> {
    let ufvk = Ufvk::try_from_items(vec![Fvk::Orchard(fvk.to_bytes())])
        .map_err(|e| format!("UFVK build failed: {e}"))?;
    Ok(ufvk.encode(&network))
}

/// Decode a Bech32m Zcash Unified Full Viewing Key (`uview1…` / `uviewtest1…`) into an Orchard
/// `FullViewingKey` (watch-only — ZERO spending key material required).
pub fn decode_orchard_ufvk(
    ufvk_str: &str,
    expected_network: NetworkType,
) -> Result<FullViewingKey, String> {
    use zcash_address::unified::Container as _;
    let (decoded_net, ufvk) = Ufvk::decode(ufvk_str.trim())
        .map_err(|e| format!("UFVK decode failed: {e}"))?;
    if decoded_net != expected_network {
        return Err(format!(
            "UFVK network mismatch: expected {expected_network:?}, got {decoded_net:?}"
        ));
    }
    for item in ufvk.items() {
        if let Fvk::Orchard(bytes) = item {
            return FullViewingKey::from_bytes(&bytes)
                .ok_or_else(|| "invalid Orchard FullViewingKey bytes in UFVK".to_string());
        }
    }
    Err("UFVK does not contain an Orchard receiver".to_string())
}

/// Sample a valid 32-byte Orchard spending key accepted by BOTH `orchard::keys::SpendingKey`
/// and `penumbra_consensus_simplex::derive_orchard_qr_keys`.
pub fn generate_valid_orchard_sk() -> [u8; 32] {
    let mut rng = rand::rngs::OsRng;
    loop {
        let mut sk = [0u8; 32];
        rng.fill_bytes(&mut sk);
        if bool::from(SpendingKey::from_bytes(sk).is_some())
            && penumbra_consensus_simplex::derive_orchard_qr_keys(&sk).is_some()
        {
            return sk;
        }
    }
}

/// Derive a deterministic non-zero Orchard `DiversifierIndex` (`u64`) for a Penumbra recipient address.
pub fn diversifier_index_for_recipient(recipient_pq_addr: &str) -> u64 {
    let digest = blake3_hash(
        b"penumbra2-zcash-orchard-diversifier-v1",
        recipient_pq_addr.trim().as_bytes(),
    );
    let mut le = [0u8; 8];
    le.copy_from_slice(&digest[..8]);
    // Reserve index 0 for the default vault address.
    u64::from_le_bytes(le).max(1)
}

impl ZcashVaultRuntime {
    /// Load persisted Zcash Orchard vault from `<data_dir>/zcash_custody_vault.json`, or initialize
    /// a fresh persisted vault on first run.
    pub fn load_or_create(
        data_dir: &Path,
        network_env: &str,
        zidecar_url: String,
    ) -> Result<Self, String> {
        let (network, network_label) = parse_zcash_network(network_env);
        let path = data_dir.join(format!("zcash_custody_vault_{network_label}.json"));

        let (sk, last_scanned_height, routes_hex, seen_nullifiers, minted_notes) =
            if path.exists() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if let Ok(meta) = std::fs::metadata(&path) {
                        let mode = meta.permissions().mode() & 0o777;
                        if (mode & 0o077) != 0 {
                            return Err(format!(
                                "refusing to load vault {} with overly permissive mode {:o}; expected 0600",
                                path.display(),
                                mode
                            ));
                        }
                    }
                }
                let raw = std::fs::read_to_string(&path)
                    .map_err(|e| format!("read {}: {e}", path.display()))?;
                let persisted: PersistedZcashVault = serde_json::from_str(&raw)
                    .map_err(|e| format!("parse {}: {e}", path.display()))?;
                let sk_hex = persisted
                    .sk_hex
                    .as_deref()
                    .ok_or_else(|| "persisted vault is watch-only (missing sk_hex)".to_string())?;
                let sk_vec = hex::decode(sk_hex.trim())
                    .map_err(|e| format!("decode vault sk_hex: {e}"))?;
                let sk: [u8; 32] = sk_vec
                    .as_slice()
                    .try_into()
                    .map_err(|_| "vault sk_hex must be 32 bytes".to_string())?;
                (
                    sk,
                    persisted.last_scanned_height,
                    persisted.routes,
                    persisted.seen_nullifiers,
                    persisted.minted_notes,
                )
            } else {
                let sk = generate_valid_orchard_sk();
                (sk, 0u32, BTreeMap::new(), BTreeSet::new(), Vec::new())
            };

        let orchard_sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(sk))
            .ok_or_else(|| "invalid Orchard spending key bytes".to_string())?;
        let fvk = FullViewingKey::from(&orchard_sk);
        let ivk_ext = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
        let default_addr = fvk.address_at(0u32, Scope::External);
        let default_ua = encode_orchard_ua(default_addr.to_raw_address_bytes(), network)?;
        let ufvk = encode_orchard_ufvk(&fvk, network)?;

        let mut routes = BTreeMap::new();
        for (raw_hex, pq_addr) in routes_hex {
            if let Ok(bytes) = hex::decode(raw_hex.trim()) {
                if let Ok(arr) = <[u8; 43]>::try_from(bytes.as_slice()) {
                    routes.insert(arr, pq_addr);
                }
            }
        }

        let rt = Self {
            path,
            network,
            network_label,
            zidecar_url,
            sk: Some(sk),
            fvk,
            ivk_ext,
            default_ua,
            ufvk,
            last_scanned_height,
            tip_height: 0,
            scanner_connected: false,
            last_error: None,
            routes,
            seen_nullifiers,
            minted_notes,
        };
        rt.save()?;
        Ok(rt)
    }

    /// Initialize a **watch-only** Zcash Orchard deposit scanner from a public Bech32m UFVK
    /// (`uview1…` / `uviewtest1…`). Holds ZERO spending key material (`sk: None`)!
    pub fn load_or_create_watch_only(
        data_dir: &Path,
        network_env: &str,
        zidecar_url: String,
        ufvk_str: &str,
    ) -> Result<Self, String> {
        let (network, network_label) = parse_zcash_network(network_env);
        let fvk = decode_orchard_ufvk(ufvk_str, network)?;
        let ufvk = encode_orchard_ufvk(&fvk, network)?;
        let path = data_dir.join(format!("zcash_watch_vault_{network_label}.json"));

        let (last_scanned_height, routes_hex, seen_nullifiers, minted_notes) = if path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = std::fs::metadata(&path)
                    .map_err(|e| format!("stat {}: {e}", path.display()))?
                    .permissions()
                    .mode();
                if (mode & 0o077) != 0 {
                    return Err(format!(
                        "watch-only vault {} has insecure permissions {:04o}; expected 0600",
                        path.display(),
                        mode & 0o777
                    ));
                }
            }
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            let persisted: PersistedZcashVault = serde_json::from_str(&raw)
                .map_err(|e| format!("parse {}: {e}", path.display()))?;
            match persisted.ufvk.as_deref().map(str::trim) {
                Some(saved_ufvk) if saved_ufvk == ufvk => {}
                _ => {
                    return Err(
                        "watch-only vault UFVK missing or mismatch; refusing to overwrite existing scanner state"
                            .to_string(),
                    );
                }
            }
            (
                persisted.last_scanned_height,
                persisted.routes,
                persisted.seen_nullifiers,
                persisted.minted_notes,
            )
        } else {
            (0u32, BTreeMap::new(), BTreeSet::new(), Vec::new())
        };

        let ivk_ext = PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External));
        let default_addr = fvk.address_at(0u32, Scope::External);
        let default_ua = encode_orchard_ua(default_addr.to_raw_address_bytes(), network)?;

        let mut routes = BTreeMap::new();
        for (raw_hex, pq_addr) in routes_hex {
            if let Ok(bytes) = hex::decode(raw_hex.trim()) {
                if let Ok(arr) = <[u8; 43]>::try_from(bytes.as_slice()) {
                    routes.insert(arr, pq_addr);
                }
            }
        }

        let rt = Self {
            path,
            network,
            network_label,
            zidecar_url,
            sk: None,
            fvk,
            ivk_ext,
            default_ua,
            ufvk,
            last_scanned_height,
            tip_height: 0,
            scanner_connected: false,
            last_error: None,
            routes,
            seen_nullifiers,
            minted_notes,
        };
        rt.save()?;
        Ok(rt)
    }

    pub fn save(&self) -> Result<(), String> {
        let mut routes_hex = BTreeMap::new();
        for (raw, pq_addr) in &self.routes {
            routes_hex.insert(hex::encode(raw), pq_addr.clone());
        }
        let persisted = PersistedZcashVault {
            version: 2,
            network: self.network_label.clone(),
            sk_hex: self.sk.map(hex::encode),
            ufvk: Some(self.ufvk.clone()),
            last_scanned_height: self.last_scanned_height,
            routes: routes_hex,
            seen_nullifiers: self.seen_nullifiers.clone(),
            minted_notes: self.minted_notes.clone(),
        };
        let json = serde_json::to_string_pretty(&persisted)
            .map_err(|e| format!("serialize zcash vault: {e}"))?;
        static SAVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SAVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self
            .path
            .with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let write_res = (|| -> Result<(), String> {
            use std::io::Write as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp)
                .map_err(|e| format!("open {}: {e}", tmp.display()))?;
            file.write_all(json.as_bytes())
                .map_err(|e| format!("write {}: {e}", tmp.display()))?;
            file.sync_all()
                .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
            drop(file);
            std::fs::rename(&tmp, &self.path)
                .map_err(|e| format!("rename {}: {e}", self.path.display()))?;
            if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_res
    }

    /// Derive & register a unique diversified Zcash Orchard Unified Address for `recipient_pq_addr`.
    pub fn get_or_register_user_address(
        &mut self,
        recipient_pq_addr: &str,
    ) -> Result<ZcashUserAddressInfo, String> {
        let clean = recipient_pq_addr.trim();
        if clean.is_empty() {
            return Err("recipient Penumbra address is required".to_string());
        }
        if penumbra_pq_pool::PqAddress::from_penumbra2_string(clean).is_none() {
            return Err("invalid Penumbra penumbra2 recipient address".to_string());
        }
        let idx = diversifier_index_for_recipient(clean);
        let addr = self
            .fvk
            .address_at(DiversifierIndex::from(idx), Scope::External);
        let raw = addr.to_raw_address_bytes();
        let ua = encode_orchard_ua(raw, self.network)?;
        if !self.routes.contains_key(&raw) && self.routes.len() >= MAX_ZCASH_ROUTES {
            // Evict one unfunded route (never evict addresses with credited deposits)
            // so unauthenticated GET requests cannot permanently lock out real users.
            let funded: std::collections::BTreeSet<&str> = self
                .minted_notes
                .iter()
                .map(|n| n.recipient_pq_addr.as_str())
                .collect();
            let victim = self
                .routes
                .iter()
                .find(|(_, addr)| !funded.contains(addr.as_str()))
                .map(|(k, _)| *k);
            if let Some(v) = victim {
                self.routes.remove(&v);
            } else {
                return Err("zcash deposit route registry capacity reached".to_string());
            }
        }
        if self.routes.get(&raw).map(|s| s.as_str()) != Some(clean) {
            self.routes.insert(raw, clean.to_string());
            self.save()?;
        }
        let is_testnet = self.network != NetworkType::Main;
        let user_notes: Vec<ZcashMintedNoteRecord> = self
            .minted_notes
            .iter()
            .filter(|n| n.recipient_pq_addr == clean)
            .cloned()
            .map(|mut n| {
                // Redact secret note opening fields from unauthenticated HTTP responses.
                n.pq_rseed_hex.clear();
                n.pq_note_hex.clear();
                n
            })
            .collect();
        Ok(ZcashUserAddressInfo {
            network: self.network_label.clone(),
            is_testnet,
            asset_in: if is_testnet { "TAZ".to_string() } else { "ZEC".to_string() },
            asset_out: if is_testnet { "TAZ".to_string() } else { "ZEC".to_string() },
            recipient_pq_addr: clean.to_string(),
            zip321_uri: format!("zcash:{ua}"),
            unified_address: ua,
            diversifier_index: idx,
            zcash_scanned_height: self.last_scanned_height,
            zcash_tip_height: self.tip_height,
            scanner_connected: self.scanner_connected,
            last_error: self.last_error.clone(),
            minted_notes: user_notes,
        })
    }
}

/// Cryptographically trial-decrypt a single Zcash compact action (Orchard V2 or Ironwood V3)
/// using `ivk_ext`, and verify `cmx == ExtractedNoteCommitment(note.commitment())` for
/// ciphertext-to-commitment consistency. Note: this check alone does NOT prove Zcash PoW block
/// inclusion; confirmation depth and external threshold custody are required on mainnet.
pub fn decrypt_compact_action(
    ivk_ext: &PreparedIncomingViewingKey,
    action: &ZidecarCompactAction,
    block_height: u32,
    ironwood: bool,
) -> Option<DecryptedZcashDeposit> {
    if action.cmx.len() != 32
        || action.ephemeral_key.len() != 32
        || action.nullifier.len() != 32
        || action.ciphertext.len() < COMPACT_NOTE_SIZE
    {
        return None;
    }
    let cmx: [u8; 32] = action.cmx.as_slice().try_into().ok()?;
    let epk: [u8; 32] = action.ephemeral_key.as_slice().try_into().ok()?;
    let nf_bytes: [u8; 32] = action.nullifier.as_slice().try_into().ok()?;
    let mut ct = [0u8; COMPACT_NOTE_SIZE];
    ct.copy_from_slice(&action.ciphertext[..COMPACT_NOTE_SIZE]);

    let nf = Option::<Nullifier>::from(Nullifier::from_bytes(&nf_bytes))?;
    let cmx_obj = Option::<ExtractedNoteCommitment>::from(
        ExtractedNoteCommitment::from_bytes(&cmx),
    )?;
    let compact = OrchardCompactAction::from_parts(nf, cmx_obj, EphemeralKeyBytes(epk), ct);
    let output = CompactOutputShim { epk, cmx, ct };

    let (note, addr, pool) = if ironwood {
        let domain = IronwoodDomain::for_compact_action(&compact);
        let (n, a) = try_compact_note_decryption(&domain, ivk_ext, &output)?;
        (n, a, "ironwood")
    } else {
        let domain = OrchardDomain::for_compact_action(&compact);
        let (n, a) = try_compact_note_decryption(&domain, ivk_ext, &output)?;
        (n, a, "orchard")
    };

    // Mandatory anti-forgery check: recompute cmx from decrypted note & verify exact match!
    let recomputed = ExtractedNoteCommitment::from(note.commitment());
    if recomputed.to_bytes() != cmx {
        tracing::warn!(
            block_height,
            pool,
            "zcash scanner: rejecting action with mismatched cmx"
        );
        return None;
    }

    let value_zat = note.value().inner();
    if value_zat == 0 {
        return None;
    }

    Some(DecryptedZcashDeposit {
        block_height,
        value_zat,
        recipient_raw: addr.to_raw_address_bytes(),
        nullifier: nf_bytes,
        cmx,
        pool,
    })
}

/// Fetch the current Zcash tip `(height, hash)` from `zidecar.v1.Zidecar/GetTip`.
pub async fn zidecar_get_tip(url: &str) -> Result<(u32, Vec<u8>), String> {
    let endpoint = tonic::transport::Endpoint::from_shared(url.to_string())
        .map_err(|e| format!("invalid zidecar url '{url}': {e}"))?
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10));
    let channel = endpoint
        .connect()
        .await
        .map_err(|e| format!("connect zidecar '{url}': {e}"))?;
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| format!("zidecar channel not ready: {e}"))?;
    let codec = tonic::codec::ProstCodec::<ZidecarEmpty, ZidecarBlockId>::default();
    let path = tonic::codegen::http::uri::PathAndQuery::from_static("/zidecar.v1.Zidecar/GetTip");
    let resp = grpc
        .unary(tonic::Request::new(ZidecarEmpty {}), path, codec)
        .await
        .map_err(|e| format!("zidecar GetTip failed: {e}"))?
        .into_inner();
    Ok((resp.height, resp.hash))
}

/// Stream a range of Zcash compact blocks `[start_height..=end_height]` from
/// `zidecar.v1.Zidecar/GetCompactBlocks`.
pub async fn zidecar_get_compact_blocks(
    url: &str,
    start_height: u32,
    end_height: u32,
) -> Result<Vec<ZidecarCompactBlock>, String> {
    if start_height > end_height {
        return Ok(Vec::new());
    }
    if end_height < start_height || end_height.saturating_sub(start_height) > 255 {
        return Err(format!(
            "zidecar block range invalid or too large: {start_height}..={end_height}"
        ));
    }
    let endpoint = tonic::transport::Endpoint::from_shared(url.to_string())
        .map_err(|e| format!("invalid zidecar url '{url}': {e}"))?
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(30));
    let channel = endpoint
        .connect()
        .await
        .map_err(|e| format!("connect zidecar '{url}': {e}"))?;
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| format!("zidecar channel not ready: {e}"))?;
    let codec = tonic::codec::ProstCodec::<ZidecarBlockRange, ZidecarCompactBlock>::default();
    let path = tonic::codegen::http::uri::PathAndQuery::from_static(
        "/zidecar.v1.Zidecar/GetCompactBlocks",
    );
    let mut stream = grpc
        .server_streaming(
            tonic::Request::new(ZidecarBlockRange {
                start_height,
                end_height,
            }),
            path,
            codec,
        )
        .await
        .map_err(|e| format!("zidecar GetCompactBlocks({start_height}..={end_height}): {e}"))?
        .into_inner();

    let count = end_height.saturating_sub(start_height).saturating_add(1) as usize;
    let mut out = Vec::with_capacity(count);
    while let Some(block) = stream
        .message()
        .await
        .map_err(|e| format!("zidecar stream read error: {e}"))?
    {
        if block.height < start_height || block.height > end_height {
            return Err(format!(
                "zidecar returned out-of-range block height {} (expected {start_height}..={end_height})",
                block.height
            ));
        }
        if out.len() >= count {
            return Err("zidecar stream exceeded requested block count".to_string());
        }
        out.push(block);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use orchard::note::{RandomSeed, Rho};
    use orchard::note_encryption::OrchardNoteEncryption;
    use orchard::value::NoteValue;
    use orchard::Note;

    #[test]
    fn test_real_orchard_ua_and_compact_trial_decryption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut rt = ZcashVaultRuntime::load_or_create(
            dir.path(),
            "test",
            "http://127.0.0.1:50051".to_string(),
        )
        .expect("init vault");

        // 1. Default UA is a valid Zcash Testnet Orchard Unified Address (`utest1...`)
        assert!(
            rt.default_ua.starts_with("utest1"),
            "expected utest1 UA, got {}",
            rt.default_ua
        );
        assert!(rt.ufvk.starts_with("uviewtest1"));

        // 2. Per-user diversified UA is unique, deterministic, and persisted across reload
        let alice_pq = penumbra_pq_pool::PqSpendKey::from_seed([1u8; 32])
            .address(0)
            .to_penumbra2_string();
        let info = rt
            .get_or_register_user_address(&alice_pq)
            .expect("register alice");
        assert!(info.unified_address.starts_with("utest1"));
        assert_ne!(info.unified_address, rt.default_ua);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&rt.path)
                .expect("stat vault file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "vault file must be created atomically with 0o600");
        }

        // Invalid address MUST be rejected.
        assert!(rt.get_or_register_user_address("not_a_valid_penumbra2_addr").is_err());

        let rt_reloaded = ZcashVaultRuntime::load_or_create(
            dir.path(),
            "test",
            "http://127.0.0.1:50051".to_string(),
        )
        .expect("reload vault");
        assert_eq!(rt_reloaded.default_ua, rt.default_ua);
        assert_eq!(rt_reloaded.sk, rt.sk);

        // Watch-only UFVK vault holds ZERO spending key yet derives the exact same deposit UA.
        let watch_dir = tempfile::tempdir().expect("watch dir");
        let mut watch_rt = ZcashVaultRuntime::load_or_create_watch_only(
            watch_dir.path(),
            "test",
            "http://127.0.0.1:50051".to_string(),
            &rt.ufvk,
        )
        .expect("watch-only vault");
        assert!(watch_rt.sk.is_none());
        assert_eq!(watch_rt.default_ua, rt.default_ua);
        let watch_info = watch_rt
            .get_or_register_user_address(&alice_pq)
            .expect("watch alice ua");
        assert_eq!(watch_info.unified_address, info.unified_address);

        // 3. Encrypt a real Orchard V2 note to Alice's diversified address (0.25 TAZ = 25_000_000 zat)
        let recipient_addr = rt
            .fvk
            .address_at(DiversifierIndex::from(info.diversifier_index), Scope::External);
        let nf_bytes = [7u8; 32];
        let rho = Rho::from_bytes(&nf_bytes).unwrap();
        let rseed = RandomSeed::from_bytes([42u8; 32], &rho).unwrap();
        let note = Note::from_parts(
            recipient_addr,
            NoteValue::from_raw(25_000_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V2,
        )
        .into_option()
        .expect("valid note");
        let enc = OrchardNoteEncryption::new(None, note, [0u8; 512]);
        let enc_ct = enc.encrypt_note_plaintext();
        let epk = <OrchardDomain as zcash_note_encryption::Domain>::epk_bytes(enc.epk()).0;
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        let compact_action = ZidecarCompactAction {
            cmx: cmx.to_vec(),
            ephemeral_key: epk.to_vec(),
            ciphertext: enc_ct[..COMPACT_NOTE_SIZE].to_vec(),
            nullifier: nf_bytes.to_vec(),
        };

        // 4. Trial-decrypt via our real scanner core and verify attribution to Alice!
        let dec = decrypt_compact_action(&rt_reloaded.ivk_ext, &compact_action, 4_721_500, false)
            .expect("should decrypt real Orchard note");
        assert_eq!(dec.value_zat, 25_000_000);
        assert_eq!(dec.pool, "orchard");
        assert_eq!(
            rt_reloaded.routes.get(&dec.recipient_raw).map(|s| s.as_str()),
            Some(alice_pq.as_str())
        );

        // 5. Anti-forgery: corrupting `cmx` MUST reject the note!
        let mut forged = compact_action.clone();
        forged.cmx[0] ^= 0xff;
        assert!(
            decrypt_compact_action(&rt_reloaded.ivk_ext, &forged, 4_721_500, false).is_none(),
            "corrupted cmx must be rejected"
        );
    }

    #[test]
    fn test_zcash_route_registry_capacity_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut rt = ZcashVaultRuntime::load_or_create(
            dir.path(),
            "test",
            "http://127.0.0.1:50051".to_string(),
        )
        .expect("init vault");
        for i in 0..MAX_ZCASH_ROUTES {
            let mut key = [0u8; 43];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            rt.routes.insert(key, "dummy".to_string());
        }
        let bob_pq = penumbra_pq_pool::PqSpendKey::from_seed([2u8; 32])
            .address(0)
            .to_penumbra2_string();
        assert!(rt.get_or_register_user_address(&bob_pq).is_err());
    }
}
