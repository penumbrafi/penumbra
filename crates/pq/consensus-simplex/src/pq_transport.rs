//! Hybrid Post-Quantum Validator P2P Transport: **FIPS 203 `ML-KEM-768` + `X25519` + `ChaCha20-Poly1305`**.
//!
//! Replaces plaintext TCP between Simplex validators with a zero-X.509 1-RTT Noise-style PQ
//! handshake powered by `aws-lc-rs` (`ML_KEM_768` + `X25519`) and `chacha20poly1305`:
//! - Server -> Client (`1,220 B`): `magic("PQ2T") || ml_kem_768_ek(1184 B) || x25519_pk(32 B)`
//! - Client -> Server (`1,124 B`): `magic("PQ2C") || ml_kem_768_ct(1088 B) || x25519_pk(32 B)`
//! - Directional 256-bit AEAD keys derived via BLAKE3 from `ss_mlkem768 || ss_x25519 || transcript`
//! - Every `P2pMessage` frame is authenticated & encrypted with `ChaCha20Poly1305` (AAD = transcript)

use std::time::{Duration, Instant};

use aws_lc_rs::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use chacha20poly1305::aead::{Aead, NewAead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
pub use ligerito_wots::bonsai::{
    verify_bonsai, BonsaiKeyPair, BonsaiPublicKey, BonsaiSignature, BONSAI_PK_BYTES,
    BONSAI_SIG_BYTES,
};
use penumbra_pq_pool::{blake3_hash, Hash32};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
const MAGIC_SERVER_HELLO: [u8; 4] = *b"PQ2T";
#[cfg(test)]
const MAGIC_CLIENT_FINISH: [u8; 4] = *b"PQ2C";
const MAGIC_AUTH_SERVER_HELLO: [u8; 4] = *b"PQ4S";
const MAGIC_AUTH_CLIENT_FINISH: [u8; 4] = *b"PQ4C";
const MAGIC_PQ5_SERVER_HELLO: [u8; 4] = *b"PQ5S";
const MAGIC_PQ5_CLIENT_FINISH: [u8; 4] = *b"PQ5C";
/// NIST FIPS 204 ML-DSA-65 public key size (bytes).
pub const ML_DSA_65_PK_BYTES: usize = 1952;
/// NIST FIPS 204 ML-DSA-65 signature size (bytes).
pub const ML_DSA_65_SIG_BYTES: usize = 3309;
const PQ5_CTX: &[u8] = b"penumbra2-pq-p2p-v5-mldsa65";
const ML_KEM_768_EK_LEN: usize = 1184;
const ML_KEM_768_CT_LEN: usize = 1088;
const X25519_PK_LEN: usize = 32;
#[cfg(test)]
const SERVER_HELLO_LEN: usize = 4 + ML_KEM_768_EK_LEN + X25519_PK_LEN;
#[cfg(test)]
const CLIENT_FINISH_LEN: usize = 4 + ML_KEM_768_CT_LEN + X25519_PK_LEN;
const AUTH_SERVER_HELLO_LEN: usize = 4 + ML_KEM_768_EK_LEN + X25519_PK_LEN;
const AUTH_CLIENT_FINISH_HDR_LEN: usize = 4 + ML_KEM_768_CT_LEN + X25519_PK_LEN;
const PQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Tighter read timeout for the unauthenticated `ClientFinish` message before heavy
/// ML-KEM decapsulation or Bonsai/ML-DSA signing.
const PQ_PRE_AUTH_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Read timeout for the encrypted body of an authenticated stream frame after its length prefix.
const PQ_FRAME_BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Global cap on concurrent unauthenticated server-side signature operations during PQ4/PQ5 handshakes.
static PRE_AUTH_SIGN_SEM: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(8));
const PQ_FRAME_PAD_BUCKET: usize = 256;
/// Default maximum concurrent pre-auth handshakes allowed from a single source IP.
pub const MAX_CONCURRENT_HANDSHAKES_PER_IP: usize = 4;

/// Per-source-IP concurrent pre-auth handshake cap with optional bypass set for known
/// validator IPs (prevents one source IP from exhausting the global handshake semaphore).
pub struct PerIpHandshakeLimiter {
    counts: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>,
    max_per_ip: usize,
    exempt_ips: std::collections::HashSet<std::net::IpAddr>,
}

impl PerIpHandshakeLimiter {
    pub fn new(
        max_per_ip: usize,
        exempt_ips: impl IntoIterator<Item = std::net::IpAddr>,
    ) -> Self {
        Self {
            counts: std::sync::Mutex::new(std::collections::HashMap::new()),
            max_per_ip,
            exempt_ips: exempt_ips.into_iter().map(|ip| ip.to_canonical()).collect(),
        }
    }

    pub fn try_acquire(
        self: &std::sync::Arc<Self>,
        ip: std::net::IpAddr,
    ) -> Option<PerIpHandshakeGuard> {
        let ip = ip.to_canonical();
        if self.exempt_ips.contains(&ip) {
            return Some(PerIpHandshakeGuard {
                limiter: self.clone(),
                ip,
                tracked: false,
            });
        }
        let mut counts = self.counts.lock().ok()?;
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.max_per_ip {
            return None;
        }
        *entry += 1;
        Some(PerIpHandshakeGuard {
            limiter: self.clone(),
            ip,
            tracked: true,
        })
    }

    #[cfg(test)]
    fn active_count(&self, ip: std::net::IpAddr) -> usize {
        let ip = ip.to_canonical();
        self.counts
            .lock()
            .ok()
            .and_then(|c| c.get(&ip).copied())
            .unwrap_or(0)
    }
}

/// RAII permit guard releasing a per-IP pre-auth handshake slot on drop.
pub struct PerIpHandshakeGuard {
    limiter: std::sync::Arc<PerIpHandshakeLimiter>,
    ip: std::net::IpAddr,
    tracked: bool,
}

impl Drop for PerIpHandshakeGuard {
    fn drop(&mut self) {
        if !self.tracked {
            return;
        }
        if let Ok(mut counts) = self.limiter.counts.lock() {
            if let Some(cnt) = counts.get_mut(&self.ip) {
                if *cnt <= 1 {
                    counts.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

#[cfg(test)]
fn derive_session_keys(
    ss_pq: &[u8],
    ss_x25519: &[u8],
    server_ek: &[u8],
    server_x25519: &[u8],
    client_ct: &[u8],
    client_x25519: &[u8],
) -> (Hash32, Zeroizing<Hash32>, Zeroizing<Hash32>) {
    let mut t_in = Vec::with_capacity(
        server_ek.len() + server_x25519.len() + client_ct.len() + client_x25519.len(),
    );
    t_in.extend_from_slice(server_ek);
    t_in.extend_from_slice(server_x25519);
    t_in.extend_from_slice(client_ct);
    t_in.extend_from_slice(client_x25519);
    let transcript = blake3_hash(b"penumbra2-pq-p2p-transcript-v1", &t_in);

    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_x25519.len() + 32));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(&transcript);

    let key_c2s = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-c2s-v1", &ikm));
    let key_s2c = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-s2c-v1", &ikm));
    (transcript, key_c2s, key_s2c)
}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_le_bytes());
    n
}

/// Perform the client side of the legacy unauthenticated `X25519 + ML-KEM-768` PQ handshake.
/// Restricted to tests: production P2P MUST use mutually Bonsai-authenticated [`PqAuthSession`].
#[cfg(test)]
pub async fn send_pq_encrypted_frame(stream: &mut TcpStream, plaintext: &[u8]) -> Result<(), String> {
    // 1. Read ServerHello (`PQ2T || ml_kem_768_ek || x25519_pk`)
    let mut hello = vec![0u8; SERVER_HELLO_LEN];
    stream
        .read_exact(&mut hello)
        .await
        .map_err(|e| format!("read PQ ServerHello: {e}"))?;
    if hello[..4] != MAGIC_SERVER_HELLO {
        return Err("invalid PQ transport magic".to_string());
    }
    let server_ek = &hello[4..4 + ML_KEM_768_EK_LEN];
    let server_x25519 = &hello[4 + ML_KEM_768_EK_LEN..];

    // 2. ML-KEM-768 encapsulate + ephemeral X25519 agreement
    let ek = EncapsulationKey::new(&ML_KEM_768, server_ek)
        .map_err(|_| "invalid peer ML-KEM-768 encapsulation key".to_string())?;
    let (ct, ss_pq) = ek
        .encapsulate()
        .map_err(|_| "ML-KEM-768 encapsulate failed".to_string())?;
    let ct_bytes = ct.as_ref();
    if ct_bytes.len() != ML_KEM_768_CT_LEN {
        return Err("unexpected ML-KEM-768 ciphertext length".to_string());
    }

    let rng = SystemRandom::new();
    let client_x_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| "X25519 keygen failed".to_string())?;
    let client_x_pub = client_x_priv
        .compute_public_key()
        .map_err(|_| "X25519 pubkey failed".to_string())?;
    let client_x_bytes = client_x_pub.as_ref().to_vec();
    if client_x_bytes.len() != X25519_PK_LEN {
        return Err("unexpected client X25519 public key length".to_string());
    }
    let ss_x25519: Vec<u8> = agree_ephemeral(
        client_x_priv,
        &UnparsedPublicKey::new(&X25519, server_x25519),
        "X25519 agreement failed".to_string(),
        |km| Ok(km.to_vec()),
    )?;

    let (transcript, key_c2s, _key_s2c) = derive_session_keys(
        ss_pq.as_ref(),
        &ss_x25519,
        server_ek,
        server_x25519,
        ct_bytes,
        &client_x_bytes,
    );

    // 3. Encrypt payload with ChaCha20-Poly1305 (AAD = handshake transcript)
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_c2s));
    let nonce_bytes = seq_nonce(0);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &transcript,
            },
        )
        .map_err(|_| "PQ AEAD encrypt failed".to_string())?;

    // 4. Send ClientFinish + encrypted frame in a single buffered write!
    let ct_len_u32 = u32::try_from(ciphertext.len())
        .map_err(|_| "PQ ciphertext exceeds u32 wire frame length".to_string())?;
    let mut out = Vec::with_capacity(CLIENT_FINISH_LEN + 4 + ciphertext.len());
    out.extend_from_slice(&MAGIC_CLIENT_FINISH);
    out.extend_from_slice(ct_bytes);
    out.extend_from_slice(&client_x_bytes);
    out.extend_from_slice(&ct_len_u32.to_le_bytes());
    out.extend_from_slice(&ciphertext);

    stream
        .write_all(&out)
        .await
        .map_err(|e| format!("write PQ frame: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush PQ frame: {e}"))?;
    Ok(())
}

/// Perform the server side of the legacy unauthenticated `X25519 + ML-KEM-768` PQ handshake.
/// Restricted to tests: production P2P MUST use mutually Bonsai-authenticated [`PqAuthSession`].
#[cfg(test)]
pub async fn accept_pq_encrypted_frame(
    stream: &mut TcpStream,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, String> {
    // 1. Generate ephemeral ML-KEM-768 + X25519 keypairs and send ServerHello
    let dk = DecapsulationKey::generate(&ML_KEM_768)
        .map_err(|_| "ML-KEM-768 keygen failed".to_string())?;
    let ek = dk
        .encapsulation_key()
        .map_err(|_| "ML-KEM-768 ek failed".to_string())?;
    let ek_bytes = ek
        .key_bytes()
        .map_err(|_| "ML-KEM-768 ek_bytes failed".to_string())?;

    let rng = SystemRandom::new();
    let server_x_priv = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| "X25519 keygen failed".to_string())?;
    let server_x_pub = server_x_priv
        .compute_public_key()
        .map_err(|_| "X25519 pubkey failed".to_string())?;
    let server_x_bytes = server_x_pub.as_ref().to_vec();
    if ek_bytes.as_ref().len() != ML_KEM_768_EK_LEN || server_x_bytes.len() != X25519_PK_LEN {
        return Err("unexpected server PQ handshake key length".to_string());
    }

    let mut hello = Vec::with_capacity(SERVER_HELLO_LEN);
    hello.extend_from_slice(&MAGIC_SERVER_HELLO);
    hello.extend_from_slice(ek_bytes.as_ref());
    hello.extend_from_slice(&server_x_bytes);
    stream
        .write_all(&hello)
        .await
        .map_err(|e| format!("write PQ ServerHello: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush PQ ServerHello: {e}"))?;

    // 2. Read ClientFinish (`PQ2C || ml_kem_768_ct || client_x25519`)
    let mut finish = vec![0u8; CLIENT_FINISH_LEN];
    stream
        .read_exact(&mut finish)
        .await
        .map_err(|e| format!("read PQ ClientFinish: {e}"))?;
    if finish[..4] != MAGIC_CLIENT_FINISH {
        return Err("invalid PQ ClientFinish magic".to_string());
    }
    let client_ct = &finish[4..4 + ML_KEM_768_CT_LEN];
    let client_x25519 = &finish[4 + ML_KEM_768_CT_LEN..];

    let ss_pq = dk
        .decapsulate(Ciphertext::from(client_ct))
        .map_err(|_| "ML-KEM-768 decapsulate failed".to_string())?;
    let ss_x25519: Vec<u8> = agree_ephemeral(
        server_x_priv,
        &UnparsedPublicKey::new(&X25519, client_x25519),
        "X25519 server agreement failed".to_string(),
        |km| Ok(km.to_vec()),
    )?;

    let (transcript, key_c2s, _key_s2c) = derive_session_keys(
        ss_pq.as_ref(),
        &ss_x25519,
        ek_bytes.as_ref(),
        &server_x_bytes,
        client_ct,
        client_x25519,
    );

    // 3. Read length-prefixed ChaCha20-Poly1305 ciphertext and decrypt/authenticate
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("read PQ frame len: {e}"))?;
    let ct_len = u32::from_le_bytes(len_buf) as usize;
    if ct_len < 16 || ct_len > max_frame_bytes {
        return Err(format!("invalid PQ ciphertext length: {ct_len}"));
    }
    let mut ct_buf = vec![0u8; ct_len];
    stream
        .read_exact(&mut ct_buf)
        .await
        .map_err(|e| format!("read PQ ciphertext: {e}"))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_c2s));
    let nonce_bytes = seq_nonce(0);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ct_buf.as_slice(),
                aad: &transcript,
            },
        )
        .map_err(|_| "PQ AEAD authentication failed (tampered frame)".to_string())
}

// -----------------------------------------------------------------------------
// v4 Persistent Mutually Bonsai-Authenticated Multiplexed PQ Transport (`PQ4S`/`PQ4C`)
// Encrypts peer validator indices inside AEAD, pads frames to 256-byte buckets, and enforces
// a strict 10-second handshake deadline against slowloris probing.
// -----------------------------------------------------------------------------

/// PQ5 header AAD and directional AEAD keys (s2c / c2s), explicitly bound to
/// `MAGIC_PQ5_SERVER_HELLO || MAGIC_PQ5_CLIENT_FINISH || chain_id_hash` to prevent cross-version
/// KDF collisions with PQ4, cross-chain session reuse, and bidirectional header key reuse.
fn derive_pq5_hdr_keys(
    chain_id_hash: &Hash32,
    server_ek: &[u8],
    server_x25519: &[u8; X25519_PK_LEN],
    client_ct: &[u8],
    client_x25519: &[u8; X25519_PK_LEN],
    ss_pq: &[u8],
    ss_x25519: &[u8; 32],
) -> (Hash32, Zeroizing<Hash32>, Zeroizing<Hash32>) {
    let mut h_in = Vec::with_capacity(
        8 + 32 + server_ek.len() + X25519_PK_LEN + client_ct.len() + X25519_PK_LEN,
    );
    h_in.extend_from_slice(&MAGIC_PQ5_SERVER_HELLO);
    h_in.extend_from_slice(&MAGIC_PQ5_CLIENT_FINISH);
    h_in.extend_from_slice(chain_id_hash);
    h_in.extend_from_slice(server_ek);
    h_in.extend_from_slice(server_x25519);
    h_in.extend_from_slice(client_ct);
    h_in.extend_from_slice(client_x25519);
    let hdr_aad = blake3_hash(b"penumbra2-pq-p2p-v5-hdr-aad", &h_in);
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + 32 + 32));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(&hdr_aad);
    let k_hdr_s2c = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v5-hdr-key-s2c", &ikm));
    let k_hdr_c2s = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v5-hdr-key-c2s", &ikm));
    (hdr_aad, k_hdr_s2c, k_hdr_c2s)
}

/// PQ4 header AAD and directional AEAD keys (`s2c` / `c2s`), bound to `chain_id_hash` to prevent
/// cross-chain session reuse and bidirectional header key reuse.
fn derive_pq4_hdr_keys(
    chain_id_hash: &Hash32,
    ss_pq: &[u8],
    ss_x25519: &[u8],
    server_ek: &[u8],
    server_x25519: &[u8],
    client_ct: &[u8],
    client_x25519: &[u8],
) -> (Hash32, Zeroizing<Hash32>, Zeroizing<Hash32>) {
    let mut h_in = Vec::with_capacity(
        32 + server_ek.len() + server_x25519.len() + client_ct.len() + client_x25519.len(),
    );
    h_in.extend_from_slice(chain_id_hash);
    h_in.extend_from_slice(server_ek);
    h_in.extend_from_slice(server_x25519);
    h_in.extend_from_slice(client_ct);
    h_in.extend_from_slice(client_x25519);
    let hdr_aad = blake3_hash(b"penumbra2-pq-p2p-v4-hdr-aad", &h_in);
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_x25519.len() + 32));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(&hdr_aad);
    let k_hdr_s2c = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v4-hdr-key-s2c", &ikm));
    let k_hdr_c2s = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v4-hdr-key-c2s", &ikm));
    (hdr_aad, k_hdr_s2c, k_hdr_c2s)
}

#[allow(clippy::too_many_arguments)]
fn derive_auth_session_keys(
    chain_id_hash: &Hash32,
    server_index: u32,
    client_index: u32,
    server_bonsai_pk: &[u8; BONSAI_PK_BYTES],
    client_bonsai_pk: &[u8; BONSAI_PK_BYTES],
    ss_pq: &[u8],
    ss_x25519: &[u8],
    server_ek: &[u8],
    server_x25519: &[u8],
    client_ct: &[u8],
    client_x25519: &[u8],
) -> (Hash32, Zeroizing<Hash32>, Zeroizing<Hash32>) {
    let mut t_in = Vec::with_capacity(
        8 + 32 + 8
            + 2 * BONSAI_PK_BYTES
            + server_ek.len()
            + server_x25519.len()
            + client_ct.len()
            + client_x25519.len(),
    );
    t_in.extend_from_slice(&MAGIC_AUTH_SERVER_HELLO);
    t_in.extend_from_slice(&MAGIC_AUTH_CLIENT_FINISH);
    t_in.extend_from_slice(chain_id_hash);
    t_in.extend_from_slice(&server_index.to_le_bytes());
    t_in.extend_from_slice(&client_index.to_le_bytes());
    t_in.extend_from_slice(server_bonsai_pk);
    t_in.extend_from_slice(client_bonsai_pk);
    t_in.extend_from_slice(server_ek);
    t_in.extend_from_slice(server_x25519);
    t_in.extend_from_slice(client_ct);
    t_in.extend_from_slice(client_x25519);
    let transcript = blake3_hash(b"penumbra2-pq-p2p-v3-transcript", &t_in);

    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_x25519.len() + 32));
    ikm.extend_from_slice(ss_pq.as_ref());
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(&transcript);

    let key_c2s = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v3-c2s", &ikm));
    let key_s2c = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v3-s2c", &ikm));
    (transcript, key_c2s, key_s2c)
}

/// Write half of a persistent Bonsai-authenticated PQ stream.
pub struct PqAuthWriter {
    pub peer_index: usize,
    writer: OwnedWriteHalf,
    transcript: Hash32,
    cipher: ChaCha20Poly1305,
    seq: u64,
}

impl PqAuthWriter {
    pub async fn send_frame(&mut self, plaintext: &[u8]) -> Result<(), String> {
        let max_plain = (u32::MAX as usize).saturating_sub(4 + PQ_FRAME_PAD_BUCKET + 16);
        if plaintext.len() > max_plain {
            return Err("PQ frame exceeds u32 length".to_string());
        }
        let raw_len = 4 + plaintext.len();
        let padded_len = raw_len.div_ceil(PQ_FRAME_PAD_BUCKET) * PQ_FRAME_PAD_BUCKET;
        let mut padded = Zeroizing::new(vec![0u8; padded_len]);
        padded[..4].copy_from_slice(&(plaintext.len() as u32).to_le_bytes());
        padded[4..4 + plaintext.len()].copy_from_slice(plaintext);

        let seq = self.seq;
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| "PQ stream tx nonce exhausted".to_string())?;
        let nonce_bytes = seq_nonce(seq);
        let ciphertext = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: padded.as_slice(),
                    aad: &self.transcript,
                },
            )
            .map_err(|_| "PQ stream AEAD encrypt failed".to_string())?;
        self.seq = next_seq;
        let ct_len = u32::try_from(ciphertext.len())
            .map_err(|_| "PQ frame exceeds u32 length".to_string())?;
        self.writer
            .write_all(&ct_len.to_le_bytes())
            .await
            .map_err(|e| format!("write PQ stream len: {e}"))?;
        self.writer
            .write_all(&ciphertext)
            .await
            .map_err(|e| format!("write PQ stream body: {e}"))?;
        self.writer
            .flush()
            .await
            .map_err(|e| format!("flush PQ stream: {e}"))?;
        Ok(())
    }
}

/// Read half of a persistent Bonsai-authenticated PQ stream.
pub struct PqAuthReader {
    pub peer_index: usize,
    reader: OwnedReadHalf,
    transcript: Hash32,
    cipher: ChaCha20Poly1305,
    seq: u64,
}

impl PqAuthReader {
    pub async fn recv_frame(&mut self, max_frame_bytes: usize) -> Result<Vec<u8>, String> {
        self.recv_frame_inner(max_frame_bytes, None).await
    }

    /// Receive a frame while enforcing the per-peer rate limiter immediately after reading the
    /// 4-byte length prefix and BEFORE allocating the ciphertext buffer or decrypting payload.
    ///
    /// Returns `Err` on rate-limit rejection so the caller closes the stream without desyncing
    /// the AEAD sequence counter or allocating oversized buffers.
    pub async fn recv_frame_rate_limited(
        &mut self,
        max_frame_bytes: usize,
        rate_limiter: &std::sync::Mutex<PeerRateLimiter>,
        max_consecutive_violations: u32,
    ) -> Result<Vec<u8>, String> {
        self.recv_frame_inner(
            max_frame_bytes,
            Some((rate_limiter, max_consecutive_violations)),
        )
        .await
    }

    async fn recv_frame_inner(
        &mut self,
        max_frame_bytes: usize,
        limiter_opt: Option<(&std::sync::Mutex<PeerRateLimiter>, u32)>,
    ) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        self.reader
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| format!("read PQ stream len: {e}"))?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        let max_ct = max_frame_bytes.saturating_add(4 + PQ_FRAME_PAD_BUCKET + 16);
        if ct_len < 16 || ct_len > max_ct {
            return Err(format!("invalid PQ stream frame length: {ct_len}"));
        }
        if let Some((limiter, max_violations)) = limiter_opt {
            let (allowed, disconnect, violations) = limiter
                .lock()
                .map(|mut l| {
                    let ok = l.allow(ct_len);
                    (
                        ok,
                        !ok && l.should_disconnect(max_violations),
                        l.consecutive_violations(),
                    )
                })
                .unwrap_or((false, true, max_violations));
            if !allowed {
                return Err(format!(
                    "rate-limited PQ4 frame before alloc: ct_len={ct_len}, violations={violations}, disconnect={disconnect}"
                ));
            }
        }
        let mut ct_buf = vec![0u8; ct_len];
        tokio::time::timeout(
            PQ_FRAME_BODY_READ_TIMEOUT,
            self.reader.read_exact(&mut ct_buf),
        )
        .await
        .map_err(|_| "read PQ stream body timed out".to_string())?
        .map_err(|e| format!("read PQ stream body: {e}"))?;
        let seq = self.seq;
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| "PQ stream rx nonce exhausted".to_string())?;
        let nonce_bytes = seq_nonce(seq);
        let padded = Zeroizing::new(
            self.cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: ct_buf.as_slice(),
                        aad: &self.transcript,
                    },
                )
                .map_err(|_| "PQ stream AEAD authentication failed".to_string())?,
        );
        self.seq = next_seq;
        if padded.len() < 4 || padded.len() % PQ_FRAME_PAD_BUCKET != 0 {
            return Err("invalid PQ4 padded frame size".to_string());
        }
        let orig_len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
        if orig_len > max_frame_bytes || orig_len > padded.len() - 4 {
            return Err("invalid PQ4 unpadded frame length".to_string());
        }
        let expected_padded = (4usize + orig_len)
            .div_ceil(PQ_FRAME_PAD_BUCKET)
            .saturating_mul(PQ_FRAME_PAD_BUCKET);
        if padded.len() != expected_padded {
            return Err("non-minimal PQ4 padded frame size".to_string());
        }
        if padded[4 + orig_len..].iter().any(|&b| b != 0) {
            return Err("non-zero padding bytes in PQ4 frame".to_string());
        }
        Ok(padded[4..4 + orig_len].to_vec())
    }
}

/// Mutually Bonsai-authenticated persistent `ML-KEM-768 + X25519 + ChaCha20-Poly1305` session.
pub struct PqAuthSession {
    pub peer_index: usize,
    pub writer: PqAuthWriter,
    pub reader: PqAuthReader,
}

impl PqAuthSession {
    /// Client-side handshake: authenticates server against `peer_bonsai_pks[expected_peer_index]`
    /// and proves our own identity with `my_bonsai_kp`.
    pub async fn connect_client(
        mut stream: TcpStream,
        my_index: usize,
        expected_peer_index: usize,
        my_bonsai_kp: &BonsaiKeyPair,
        peer_bonsai_pks: &[[u8; BONSAI_PK_BYTES]],
        chain_id_hash: &Hash32,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let chain_id_hash = *chain_id_hash;
        if my_index >= peer_bonsai_pks.len()
            || expected_peer_index >= peer_bonsai_pks.len()
            || my_index == expected_peer_index
        {
            return Err(format!(
                "invalid PQ4 peer indices: my_index={my_index}, expected_peer_index={expected_peer_index}, len={}",
                peer_bonsai_pks.len()
            ));
        }
        let my_index_u32 = u32::try_from(my_index)
            .map_err(|_| "PQ4 my_index exceeds u32".to_string())?;
        let expected_peer_u32 = u32::try_from(expected_peer_index)
            .map_err(|_| "PQ4 expected_peer_index exceeds u32".to_string())?;

        tokio::time::timeout(PQ_HANDSHAKE_TIMEOUT, async move {
            // 1. Read ServerHello (`PQ4S || ml_kem_768_ek || x25519_pk`) — zero cleartext index!
            let mut hello = vec![0u8; AUTH_SERVER_HELLO_LEN];
            stream
                .read_exact(&mut hello)
                .await
                .map_err(|e| format!("read PQ4 ServerHello: {e}"))?;
            if hello[..4] != MAGIC_AUTH_SERVER_HELLO {
                return Err("invalid PQ4 ServerHello magic".to_string());
            }
            let server_ek = &hello[4..4 + ML_KEM_768_EK_LEN];
            let server_x25519 = &hello[4 + ML_KEM_768_EK_LEN..];

            // 2. ML-KEM-768 encapsulate + ephemeral X25519 (send NO client Bonsai signature yet!)
            let ek = EncapsulationKey::new(&ML_KEM_768, server_ek)
                .map_err(|_| "invalid peer ML-KEM-768 ek".to_string())?;
            let (ct, ss_pq) = ek
                .encapsulate()
                .map_err(|_| "ML-KEM-768 encapsulate failed".to_string())?;
            let ct_bytes = ct.as_ref();
            if ct_bytes.len() != ML_KEM_768_CT_LEN {
                return Err("unexpected ML-KEM-768 ct len".to_string());
            }
            let rng = SystemRandom::new();
            let client_x_priv = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| "X25519 keygen failed".to_string())?;
            let client_x_pub = client_x_priv
                .compute_public_key()
                .map_err(|_| "X25519 pubkey failed".to_string())?;
            let client_x_bytes = client_x_pub.as_ref().to_vec();
            if client_x_bytes.len() != X25519_PK_LEN {
                return Err("unexpected client X25519 pubkey len".to_string());
            }
            let ss_x25519: Zeroizing<Vec<u8>> = agree_ephemeral(
                client_x_priv,
                &UnparsedPublicKey::new(&X25519, server_x25519),
                "X25519 agreement failed".to_string(),
                |km| Ok(Zeroizing::new(km.to_vec())),
            )?;

            let mut out = Vec::with_capacity(AUTH_CLIENT_FINISH_HDR_LEN);
            out.extend_from_slice(&MAGIC_AUTH_CLIENT_FINISH);
            out.extend_from_slice(ct_bytes);
            out.extend_from_slice(&client_x_bytes);
            stream
                .write_all(&out)
                .await
                .map_err(|e| format!("write PQ4 ClientFinish: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ4 ClientFinish: {e}"))?;

            let (hdr_aad, k_hdr_s2c, k_hdr_c2s) = derive_pq4_hdr_keys(
                &chain_id_hash,
                ss_pq.as_ref(),
                &ss_x25519,
                server_ek,
                server_x25519,
                ct_bytes,
                &client_x_bytes,
            );
            let hdr_cipher_s2c = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_s2c));
            let hdr_cipher_c2s = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_c2s));

            // 3. Read & verify ServerAuth encrypted `server_index || server_sig` BEFORE signing!
            // An unauthenticated MITM can never elicit a client Bonsai signature.
            let mut slen_buf = [0u8; 4];
            stream
                .read_exact(&mut slen_buf)
                .await
                .map_err(|e| format!("read PQ4 ServerAuth len: {e}"))?;
            let slen = u32::from_le_bytes(slen_buf) as usize;
            if slen != 4 + BONSAI_SIG_BYTES + 16 {
                return Err(format!("unexpected PQ4 ServerAuth len: {slen}"));
            }
            let mut s_enc = vec![0u8; slen];
            stream
                .read_exact(&mut s_enc)
                .await
                .map_err(|e| format!("read PQ4 ServerAuth body: {e}"))?;

            let server_plain = hdr_cipher_s2c
                .decrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &s_enc,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "decrypt PQ4 ServerAuth failed".to_string())?;
            if server_plain.len() != 4 + BONSAI_SIG_BYTES {
                return Err("invalid PQ4 ServerAuth payload size".to_string());
            }
            let server_index =
                u32::from_le_bytes([server_plain[0], server_plain[1], server_plain[2], server_plain[3]])
                    as usize;
            if server_index != expected_peer_index {
                return Err(format!(
                    "PQ4 server index mismatch: expected {expected_peer_index}, got {server_index}"
                ));
            }
            let server_sig = BonsaiSignature::from_bytes(&server_plain[4..])
                .ok_or_else(|| "decode server Bonsai sig failed".to_string())?;
            let mut srv_auth_in = Vec::with_capacity(32 + 4 + BONSAI_PK_BYTES);
            srv_auth_in.extend_from_slice(&hdr_aad);
            srv_auth_in.extend_from_slice(&expected_peer_u32.to_le_bytes());
            srv_auth_in.extend_from_slice(&peer_bonsai_pks[server_index]);
            let server_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v4-server-auth", &srv_auth_in);
            let server_pk = BonsaiPublicKey::from_bytes(&peer_bonsai_pks[server_index]);
            if !verify_bonsai(&server_pk, &server_auth_msg, &server_sig) {
                return Err(format!(
                    "PQ4 server {server_index} failed 160-bit Bonsai identity verification"
                ));
            }

            // 4. Only AFTER authenticating the server, sign transcript and send encrypted
            // `my_index || client_sig` under `k_hdr` with `seq_nonce(1)`.
            let my_bonsai_pk = my_bonsai_kp.pk.to_bytes();
            let (transcript, key_c2s, key_s2c) = derive_auth_session_keys(
                &chain_id_hash,
                expected_peer_u32,
                my_index_u32,
                &peer_bonsai_pks[expected_peer_index],
                &my_bonsai_pk,
                ss_pq.as_ref(),
                &ss_x25519,
                server_ek,
                server_x25519,
                ct_bytes,
                &client_x_bytes,
            );
            let client_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v4-client-auth", &transcript);
            let kp_clone = my_bonsai_kp.clone();
            let client_sig_bytes = tokio::task::spawn_blocking(move || {
                kp_clone.sign_deterministic(&client_auth_msg).to_bytes()
            })
            .await
            .map_err(|_| "client Bonsai sign task panicked".to_string())?;
            let mut client_payload = Vec::with_capacity(4 + BONSAI_SIG_BYTES);
            client_payload.extend_from_slice(&my_index_u32.to_le_bytes());
            client_payload.extend_from_slice(&client_sig_bytes);
            let enc_client = hdr_cipher_c2s
                .encrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &client_payload,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "encrypt client Bonsai auth failed".to_string())?;
            let enc_len = u32::try_from(enc_client.len())
                .map_err(|_| "client auth len overflow".to_string())?;
            stream
                .write_all(&enc_len.to_le_bytes())
                .await
                .map_err(|e| format!("write PQ4 ClientAuth len: {e}"))?;
            stream
                .write_all(&enc_client)
                .await
                .map_err(|e| format!("write PQ4 ClientAuth body: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ4 ClientAuth: {e}"))?;

            let s2c_cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_s2c));
            let c2s_cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_c2s));

            let (r_half, w_half) = stream.into_split();
            Ok(Self {
                peer_index: server_index,
                writer: PqAuthWriter {
                    peer_index: server_index,
                    writer: w_half,
                    transcript,
                    cipher: c2s_cipher,
                    seq: 1,
                },
                reader: PqAuthReader {
                    peer_index: server_index,
                    reader: r_half,
                    transcript,
                    cipher: s2c_cipher,
                    seq: 1,
                },
            })
        })
        .await
        .map_err(|_| "PQ4 client handshake timed out".to_string())?
    }

    /// Server-side handshake: authenticates connecting peer against `peer_bonsai_pks[client_index]`
    /// and proves our own identity with `my_bonsai_kp`.
    pub async fn accept_server(
        mut stream: TcpStream,
        my_index: usize,
        my_bonsai_kp: &BonsaiKeyPair,
        peer_bonsai_pks: &[[u8; BONSAI_PK_BYTES]],
        chain_id_hash: &Hash32,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let chain_id_hash = *chain_id_hash;
        if my_index >= peer_bonsai_pks.len() {
            return Err(format!("PQ4 server my_index {my_index} out of range"));
        }
        let my_index_u32 = u32::try_from(my_index)
            .map_err(|_| "PQ4 server my_index exceeds u32".to_string())?;

        tokio::time::timeout(PQ_HANDSHAKE_TIMEOUT, async move {
            // 1. Ephemeral ML-KEM-768 + X25519 ServerHello (`PQ4S || ek || server_x25519`)
            let dk = DecapsulationKey::generate(&ML_KEM_768)
                .map_err(|_| "ML-KEM-768 keygen failed".to_string())?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| "ML-KEM-768 ek failed".to_string())?;
            let ek_bytes = ek
                .key_bytes()
                .map_err(|_| "ML-KEM-768 ek_bytes failed".to_string())?;
            let rng = SystemRandom::new();
            let server_x_priv = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| "X25519 keygen failed".to_string())?;
            let server_x_pub = server_x_priv
                .compute_public_key()
                .map_err(|_| "X25519 pubkey failed".to_string())?;
            let server_x_bytes = server_x_pub.as_ref().to_vec();
            if ek_bytes.as_ref().len() != ML_KEM_768_EK_LEN || server_x_bytes.len() != X25519_PK_LEN
            {
                return Err("unexpected server PQ4 handshake key length".to_string());
            }

            let mut hello = Vec::with_capacity(AUTH_SERVER_HELLO_LEN);
            hello.extend_from_slice(&MAGIC_AUTH_SERVER_HELLO);
            hello.extend_from_slice(ek_bytes.as_ref());
            hello.extend_from_slice(&server_x_bytes);
            stream
                .write_all(&hello)
                .await
                .map_err(|e| format!("write PQ4 ServerHello: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ4 ServerHello: {e}"))?;

            // 2. Read ClientFinish header (`PQ4C || client_ct || client_x25519`) with tight
            //    pre-auth timeout before decapsulation or Bonsai signing.
            let mut hdr = vec![0u8; AUTH_CLIENT_FINISH_HDR_LEN];
            tokio::time::timeout(PQ_PRE_AUTH_READ_TIMEOUT, stream.read_exact(&mut hdr))
                .await
                .map_err(|_| "PQ4 ClientFinish read timed out".to_string())?
                .map_err(|e| format!("read PQ4 ClientFinish: {e}"))?;
            if hdr[..4] != MAGIC_AUTH_CLIENT_FINISH {
                return Err("invalid PQ4 ClientFinish magic".to_string());
            }
            let client_ct = &hdr[4..4 + ML_KEM_768_CT_LEN];
            let client_x25519 = &hdr[4 + ML_KEM_768_CT_LEN..];

            let ss_pq = dk
                .decapsulate(Ciphertext::from(client_ct))
                .map_err(|_| "ML-KEM-768 decapsulate failed".to_string())?;
            let ss_x25519: Zeroizing<Vec<u8>> = agree_ephemeral(
                server_x_priv,
                &UnparsedPublicKey::new(&X25519, client_x25519),
                "X25519 server agreement failed".to_string(),
                |km| Ok(Zeroizing::new(km.to_vec())),
            )?;

            let (hdr_aad, k_hdr_s2c, k_hdr_c2s) = derive_pq4_hdr_keys(
                &chain_id_hash,
                ss_pq.as_ref(),
                &ss_x25519,
                ek_bytes.as_ref(),
                &server_x_bytes,
                client_ct,
                client_x25519,
            );
            let hdr_cipher_s2c = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_s2c));
            let hdr_cipher_c2s = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_c2s));

            // 3. Server authenticates FIRST under directional `k_hdr_s2c` (`seq_nonce(0)`) so
            // clients never sign for an unauthenticated MITM responder.
            let my_bonsai_pk = my_bonsai_kp.pk.to_bytes();
            let mut srv_auth_in = Vec::with_capacity(32 + 4 + BONSAI_PK_BYTES);
            srv_auth_in.extend_from_slice(&hdr_aad);
            srv_auth_in.extend_from_slice(&my_index_u32.to_le_bytes());
            srv_auth_in.extend_from_slice(&my_bonsai_pk);
            let server_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v4-server-auth", &srv_auth_in);
            let _sign_permit = tokio::time::timeout(
                PQ_PRE_AUTH_READ_TIMEOUT,
                PRE_AUTH_SIGN_SEM.acquire(),
            )
            .await
            .map_err(|_| "PQ4 pre-auth sign semaphore timed out".to_string())?
            .map_err(|_| "PQ4 pre-auth sign semaphore closed".to_string())?;
            let kp_clone = my_bonsai_kp.clone();
            let server_sig_bytes = tokio::task::spawn_blocking(move || {
                kp_clone.sign_deterministic(&server_auth_msg).to_bytes()
            })
            .await
            .map_err(|_| "server Bonsai sign task panicked".to_string())?;
            drop(_sign_permit);
            let mut server_payload = Vec::with_capacity(4 + BONSAI_SIG_BYTES);
            server_payload.extend_from_slice(&my_index_u32.to_le_bytes());
            server_payload.extend_from_slice(&server_sig_bytes);
            let enc_srv = hdr_cipher_s2c
                .encrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &server_payload,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "encrypt server Bonsai auth failed".to_string())?;
            let slen = u32::try_from(enc_srv.len())
                .map_err(|_| "server auth len overflow".to_string())?;
            stream
                .write_all(&slen.to_le_bytes())
                .await
                .map_err(|e| format!("write PQ4 ServerAuth len: {e}"))?;
            stream
                .write_all(&enc_srv)
                .await
                .map_err(|e| format!("write PQ4 ServerAuth body: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ4 ServerAuth: {e}"))?;

            // 4. Read & verify ClientAuth encrypted `client_index || client_sig` under `k_hdr_c2s`.
            let mut clen_buf = [0u8; 4];
            tokio::time::timeout(
                PQ_PRE_AUTH_READ_TIMEOUT,
                stream.read_exact(&mut clen_buf),
            )
            .await
            .map_err(|_| "read PQ4 ClientAuth len timed out".to_string())?
            .map_err(|e| format!("read PQ4 ClientAuth len: {e}"))?;
            let clen = u32::from_le_bytes(clen_buf) as usize;
            if clen != 4 + BONSAI_SIG_BYTES + 16 {
                return Err(format!("unexpected PQ4 ClientAuth len: {clen}"));
            }
            let mut c_enc = vec![0u8; clen];
            tokio::time::timeout(
                PQ_PRE_AUTH_READ_TIMEOUT,
                stream.read_exact(&mut c_enc),
            )
            .await
            .map_err(|_| "read PQ4 ClientAuth body timed out".to_string())?
            .map_err(|e| format!("read PQ4 ClientAuth body: {e}"))?;

            let client_plain = hdr_cipher_c2s
                .decrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &c_enc,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "decrypt PQ4 ClientAuth failed".to_string())?;
            if client_plain.len() != 4 + BONSAI_SIG_BYTES {
                return Err("invalid PQ4 ClientAuth payload size".to_string());
            }
            let client_index =
                u32::from_le_bytes([client_plain[0], client_plain[1], client_plain[2], client_plain[3]])
                    as usize;
            if client_index >= peer_bonsai_pks.len() || client_index == my_index {
                return Err(format!("invalid PQ4 client_index {client_index}"));
            }

            let (transcript, key_c2s, key_s2c) = derive_auth_session_keys(
                &chain_id_hash,
                my_index_u32,
                client_index as u32,
                &my_bonsai_pk,
                &peer_bonsai_pks[client_index],
                ss_pq.as_ref(),
                &ss_x25519,
                ek_bytes.as_ref(),
                &server_x_bytes,
                client_ct,
                client_x25519,
            );

            let client_sig = BonsaiSignature::from_bytes(&client_plain[4..])
                .ok_or_else(|| "decode client Bonsai sig failed".to_string())?;
            let client_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v4-client-auth", &transcript);
            let client_pk = BonsaiPublicKey::from_bytes(&peer_bonsai_pks[client_index]);
            if !verify_bonsai(&client_pk, &client_auth_msg, &client_sig) {
                return Err(format!(
                    "PQ4 client {client_index} failed 160-bit Bonsai identity verification"
                ));
            }
            let c2s_cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_c2s));
            let s2c_cipher = ChaCha20Poly1305::new(Key::from_slice(&*key_s2c));

            let (r_half, w_half) = stream.into_split();
            Ok(Self {
                peer_index: client_index,
                writer: PqAuthWriter {
                    peer_index: client_index,
                    writer: w_half,
                    transcript,
                    cipher: s2c_cipher,
                    seq: 1,
                },
                reader: PqAuthReader {
                    peer_index: client_index,
                    reader: r_half,
                    transcript,
                    cipher: c2s_cipher,
                    seq: 1,
                },
            })
        })
        .await
        .map_err(|_| "PQ4 server handshake timed out".to_string())?
    }
}

/// NIST FIPS 204 `ML-DSA-65` validator transport identity keypair (pure-Rust RustCrypto `ml-dsa`).
#[derive(Clone)]
pub struct MlDsa65KeyPair {
    sk: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    vk: ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
}

impl MlDsa65KeyPair {
    /// Deterministically derive an `ML-DSA-65` transport identity keypair from a 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let rnd = Zeroizing::new(blake3_hash(b"penumbra2-mldsa65-transport-v1", seed));
        let mut seed_arr = ml_dsa::Seed::from(*rnd);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed_arr);
        seed_arr.zeroize();
        let vk = sk.expanded_key().verifying_key();
        Self { sk, vk }
    }

    /// Return the 1,952-byte FIPS 204 `ML-DSA-65` public verification key.
    pub fn public_key_bytes(&self) -> [u8; ML_DSA_65_PK_BYTES] {
        let enc = self.vk.encode();
        let mut out = [0u8; ML_DSA_65_PK_BYTES];
        out.copy_from_slice(enc.as_slice());
        out
    }

    /// Produce a deterministic FIPS 204 `ML-DSA-65` signature (3,309 bytes) bound to `PQ5_CTX`.
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; ML_DSA_65_SIG_BYTES], String> {
        let sig = self
            .sk
            .expanded_key()
            .sign_deterministic(msg, PQ5_CTX)
            .map_err(|e| format!("ML-DSA-65 sign_deterministic failed: {e:?}"))?;
        let enc = sig.encode();
        let mut out = [0u8; ML_DSA_65_SIG_BYTES];
        out.copy_from_slice(enc.as_slice());
        Ok(out)
    }
}

/// Verify a FIPS 204 `ML-DSA-65` validator transport signature bound to `PQ5_CTX`.
pub fn verify_mldsa65(
    pk: &[u8; ML_DSA_65_PK_BYTES],
    msg: &[u8],
    sig: &[u8; ML_DSA_65_SIG_BYTES],
) -> bool {
    let Ok(vk_enc) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(pk.as_slice()) else {
        return false;
    };
    let Ok(sig_enc) = ml_dsa::EncodedSignature::<ml_dsa::MlDsa65>::try_from(sig.as_slice()) else {
        return false;
    };
    let Some(parsed_sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(&sig_enc) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&vk_enc);
    vk.verify_with_context(msg, PQ5_CTX, &parsed_sig)
}

#[allow(clippy::too_many_arguments)]
fn derive_pq5_session_keys(
    chain_id_hash: &Hash32,
    server_index: u32,
    client_index: u32,
    server_mldsa_pk: &[u8; ML_DSA_65_PK_BYTES],
    client_mldsa_pk: &[u8; ML_DSA_65_PK_BYTES],
    ss_pq: &[u8],
    ss_x25519: &[u8],
    server_ek: &[u8],
    server_x25519: &[u8],
    client_ct: &[u8],
    client_x25519: &[u8],
) -> (Hash32, Zeroizing<Hash32>, Zeroizing<Hash32>) {
    let mut t_in = Vec::with_capacity(
        8 + 32 + 8
            + 2 * ML_DSA_65_PK_BYTES
            + server_ek.len()
            + server_x25519.len()
            + client_ct.len()
            + client_x25519.len(),
    );
    t_in.extend_from_slice(&MAGIC_PQ5_SERVER_HELLO);
    t_in.extend_from_slice(&MAGIC_PQ5_CLIENT_FINISH);
    t_in.extend_from_slice(chain_id_hash);
    t_in.extend_from_slice(&server_index.to_le_bytes());
    t_in.extend_from_slice(&client_index.to_le_bytes());
    t_in.extend_from_slice(server_mldsa_pk);
    t_in.extend_from_slice(client_mldsa_pk);
    t_in.extend_from_slice(server_ek);
    t_in.extend_from_slice(server_x25519);
    t_in.extend_from_slice(client_ct);
    t_in.extend_from_slice(client_x25519);
    let transcript = blake3_hash(b"penumbra2-pq-p2p-v5-transcript", &t_in);

    let mut ikm = Zeroizing::new(Vec::with_capacity(ss_pq.len() + ss_x25519.len() + 32));
    ikm.extend_from_slice(ss_pq);
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(&transcript);

    let key_c2s = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v5-c2s", &ikm));
    let key_s2c = Zeroizing::new(blake3_hash(b"penumbra2-pq-p2p-v5-s2c", &ikm));
    (transcript, key_c2s, key_s2c)
}

impl PqAuthSession {
    /// Client-side **PQ5** 2-RTT server-authenticates-first handshake using NIST FIPS 204
    /// `ML-DSA-65` static validator identities (upgraded from 160-bit Bonsai).
    pub async fn connect_client_mldsa65(
        mut stream: TcpStream,
        my_index: usize,
        expected_peer_index: usize,
        my_kp: &MlDsa65KeyPair,
        peer_pks: &[[u8; ML_DSA_65_PK_BYTES]],
        chain_id_hash: &Hash32,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let chain_id_hash = *chain_id_hash;
        if my_index >= peer_pks.len()
            || expected_peer_index >= peer_pks.len()
            || my_index == expected_peer_index
        {
            return Err(format!(
                "invalid PQ5 peer indices: my_index={my_index}, expected={expected_peer_index}, len={}",
                peer_pks.len()
            ));
        }
        let my_index_u32 =
            u32::try_from(my_index).map_err(|_| "PQ5 my_index exceeds u32".to_string())?;
        let expected_peer_u32 = u32::try_from(expected_peer_index)
            .map_err(|_| "PQ5 expected_peer_index exceeds u32".to_string())?;

        tokio::time::timeout(PQ_HANDSHAKE_TIMEOUT, async move {
            let mut hello = vec![0u8; AUTH_SERVER_HELLO_LEN];
            stream
                .read_exact(&mut hello)
                .await
                .map_err(|e| format!("read PQ5 ServerHello: {e}"))?;
            if hello[..4] != MAGIC_PQ5_SERVER_HELLO {
                return Err("invalid PQ5 ServerHello magic".to_string());
            }
            let server_ek = &hello[4..4 + ML_KEM_768_EK_LEN];
            let server_x25519 = &hello[4 + ML_KEM_768_EK_LEN..];

            let ek = EncapsulationKey::new(&ML_KEM_768, server_ek)
                .map_err(|_| "invalid peer ML-KEM-768 ek".to_string())?;
            let (ct, ss_pq) = ek
                .encapsulate()
                .map_err(|_| "ML-KEM-768 encapsulate failed".to_string())?;
            let ct_bytes = ct.as_ref();
            if ct_bytes.len() != ML_KEM_768_CT_LEN {
                return Err(format!(
                    "PQ5 ML-KEM-768 ct len {} != {ML_KEM_768_CT_LEN}",
                    ct_bytes.len()
                ));
            }
            let rng = SystemRandom::new();
            let client_x_priv = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| "X25519 keygen failed".to_string())?;
            let client_x_pub = client_x_priv
                .compute_public_key()
                .map_err(|_| "X25519 pubkey failed".to_string())?;
            let client_x_bytes = client_x_pub.as_ref().to_vec();
            if client_x_bytes.len() != X25519_PK_LEN {
                return Err("PQ5 client X25519 pubkey len mismatch".to_string());
            }
            let ss_x25519: Zeroizing<Vec<u8>> = agree_ephemeral(
                client_x_priv,
                &UnparsedPublicKey::new(&X25519, server_x25519),
                "X25519 agreement failed".to_string(),
                |km| Ok(Zeroizing::new(km.to_vec())),
            )?;

            let mut out = Vec::with_capacity(AUTH_CLIENT_FINISH_HDR_LEN);
            out.extend_from_slice(&MAGIC_PQ5_CLIENT_FINISH);
            out.extend_from_slice(ct_bytes);
            out.extend_from_slice(&client_x_bytes);
            stream
                .write_all(&out)
                .await
                .map_err(|e| format!("write PQ5 ClientFinish: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ5 ClientFinish: {e}"))?;

            let ss_x_arr: Zeroizing<[u8; X25519_PK_LEN]> = Zeroizing::new(
                ss_x25519
                    .as_slice()
                    .try_into()
                    .map_err(|_| "PQ5 ss_x25519 len mismatch".to_string())?,
            );
            let server_ek_arr: [u8; ML_KEM_768_EK_LEN] = server_ek
                .try_into()
                .map_err(|_| "PQ5 server ek len mismatch".to_string())?;
            let server_x_arr: [u8; X25519_PK_LEN] = server_x25519
                .try_into()
                .map_err(|_| "PQ5 server x25519 len mismatch".to_string())?;
            let client_x_arr: [u8; X25519_PK_LEN] = client_x_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "PQ5 client x25519 len mismatch".to_string())?;
            let (hdr_aad, k_hdr_s2c, k_hdr_c2s) = derive_pq5_hdr_keys(
                &chain_id_hash,
                &server_ek_arr,
                &server_x_arr,
                ct_bytes,
                &client_x_arr,
                ss_pq.as_ref(),
                &*ss_x_arr,
            );
            let hdr_cipher_s2c = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_s2c));
            let hdr_cipher_c2s = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_c2s));

            // Verify ServerAuth BEFORE signing!
            let mut slen_buf = [0u8; 4];
            stream
                .read_exact(&mut slen_buf)
                .await
                .map_err(|e| format!("read PQ5 ServerAuth len: {e}"))?;
            let slen = u32::from_le_bytes(slen_buf) as usize;
            if slen != 4 + ML_DSA_65_SIG_BYTES + 16 {
                return Err(format!("unexpected PQ5 ServerAuth len: {slen}"));
            }
            let mut s_enc = vec![0u8; slen];
            stream
                .read_exact(&mut s_enc)
                .await
                .map_err(|e| format!("read PQ5 ServerAuth body: {e}"))?;
            let server_plain = hdr_cipher_s2c
                .decrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &s_enc,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "decrypt PQ5 ServerAuth failed".to_string())?;
            if server_plain.len() != 4 + ML_DSA_65_SIG_BYTES {
                return Err(format!(
                    "PQ5 ServerAuth plaintext len {} != {}",
                    server_plain.len(),
                    4 + ML_DSA_65_SIG_BYTES
                ));
            }
            let server_index = u32::from_le_bytes([
                server_plain[0],
                server_plain[1],
                server_plain[2],
                server_plain[3],
            ]) as usize;
            if server_index != expected_peer_index {
                return Err("PQ5 server index mismatch".to_string());
            }
            let server_sig: [u8; ML_DSA_65_SIG_BYTES] = server_plain[4..]
                .try_into()
                .map_err(|_| "invalid PQ5 server sig len".to_string())?;
            let mut srv_auth_in = Vec::with_capacity(32 + 4 + ML_DSA_65_PK_BYTES);
            srv_auth_in.extend_from_slice(&hdr_aad);
            srv_auth_in.extend_from_slice(&expected_peer_u32.to_le_bytes());
            srv_auth_in.extend_from_slice(&peer_pks[server_index]);
            let server_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v5-server-auth", &srv_auth_in);
            if !verify_mldsa65(&peer_pks[server_index], &server_auth_msg, &server_sig) {
                return Err("PQ5 server failed ML-DSA-65 identity verification".to_string());
            }

            let my_pk = my_kp.public_key_bytes();
            let (transcript, key_c2s, key_s2c) = derive_pq5_session_keys(
                &chain_id_hash,
                expected_peer_u32,
                my_index_u32,
                &peer_pks[expected_peer_index],
                &my_pk,
                ss_pq.as_ref(),
                &ss_x25519,
                server_ek,
                server_x25519,
                ct_bytes,
                &client_x_bytes,
            );
            let client_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v5-client-auth", &transcript);
            let kp_clone = my_kp.clone();
            let client_sig = tokio::task::spawn_blocking(move || kp_clone.sign(&client_auth_msg))
                .await
                .map_err(|_| "client ML-DSA-65 sign panicked".to_string())?
                .map_err(|e| format!("client ML-DSA-65 sign failed: {e}"))?;
            let mut client_payload = Vec::with_capacity(4 + ML_DSA_65_SIG_BYTES);
            client_payload.extend_from_slice(&my_index_u32.to_le_bytes());
            client_payload.extend_from_slice(&client_sig);
            let enc_client = hdr_cipher_c2s
                .encrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &client_payload,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "encrypt PQ5 client auth failed".to_string())?;
            let enc_len = u32::try_from(enc_client.len())
                .map_err(|_| "PQ5 client auth len overflow".to_string())?;
            stream
                .write_all(&enc_len.to_le_bytes())
                .await
                .map_err(|e| format!("write PQ5 ClientAuth len: {e}"))?;
            stream
                .write_all(&enc_client)
                .await
                .map_err(|e| format!("write PQ5 ClientAuth body: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ5 ClientAuth: {e}"))?;

            let (r_half, w_half) = stream.into_split();
            Ok(Self {
                peer_index: server_index,
                writer: PqAuthWriter {
                    peer_index: server_index,
                    writer: w_half,
                    transcript,
                    cipher: ChaCha20Poly1305::new(Key::from_slice(&*key_c2s)),
                    seq: 1,
                },
                reader: PqAuthReader {
                    peer_index: server_index,
                    reader: r_half,
                    transcript,
                    cipher: ChaCha20Poly1305::new(Key::from_slice(&*key_s2c)),
                    seq: 1,
                },
            })
        })
        .await
        .map_err(|_| "PQ5 client handshake timed out".to_string())?
    }

    /// Server-side **PQ5** 2-RTT server-authenticates-first handshake using NIST FIPS 204
    /// `ML-DSA-65` static validator identities.
    pub async fn accept_server_mldsa65(
        mut stream: TcpStream,
        my_index: usize,
        my_kp: &MlDsa65KeyPair,
        peer_pks: &[[u8; ML_DSA_65_PK_BYTES]],
        chain_id_hash: &Hash32,
    ) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        let chain_id_hash = *chain_id_hash;
        if my_index >= peer_pks.len() {
            return Err(format!("PQ5 server my_index {my_index} out of range"));
        }
        let my_index_u32 =
            u32::try_from(my_index).map_err(|_| "PQ5 my_index exceeds u32".to_string())?;

        tokio::time::timeout(PQ_HANDSHAKE_TIMEOUT, async move {
            let dk = DecapsulationKey::generate(&ML_KEM_768)
                .map_err(|_| "ML-KEM-768 keygen failed".to_string())?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| "ML-KEM-768 ek failed".to_string())?;
            let ek_bytes = ek
                .key_bytes()
                .map_err(|_| "ML-KEM-768 ek_bytes failed".to_string())?;
            let rng = SystemRandom::new();
            let server_x_priv = EphemeralPrivateKey::generate(&X25519, &rng)
                .map_err(|_| "X25519 keygen failed".to_string())?;
            let server_x_pub = server_x_priv
                .compute_public_key()
                .map_err(|_| "X25519 pubkey failed".to_string())?;
            let server_x_bytes = server_x_pub.as_ref().to_vec();
            if ek_bytes.as_ref().len() != ML_KEM_768_EK_LEN || server_x_bytes.len() != X25519_PK_LEN {
                return Err("PQ5 server keygen produced unexpected key length".to_string());
            }

            let mut hello = Vec::with_capacity(AUTH_SERVER_HELLO_LEN);
            hello.extend_from_slice(&MAGIC_PQ5_SERVER_HELLO);
            hello.extend_from_slice(ek_bytes.as_ref());
            hello.extend_from_slice(&server_x_bytes);
            stream
                .write_all(&hello)
                .await
                .map_err(|e| format!("write PQ5 ServerHello: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ5 ServerHello: {e}"))?;

            let mut hdr = vec![0u8; AUTH_CLIENT_FINISH_HDR_LEN];
            tokio::time::timeout(PQ_PRE_AUTH_READ_TIMEOUT, stream.read_exact(&mut hdr))
                .await
                .map_err(|_| "PQ5 ClientFinish read timed out".to_string())?
                .map_err(|e| format!("read PQ5 ClientFinish: {e}"))?;
            if hdr[..4] != MAGIC_PQ5_CLIENT_FINISH {
                return Err("invalid PQ5 ClientFinish magic".to_string());
            }
            let client_ct = &hdr[4..4 + ML_KEM_768_CT_LEN];
            let client_x25519 = &hdr[4 + ML_KEM_768_CT_LEN..];

            let ss_pq = dk
                .decapsulate(Ciphertext::from(client_ct))
                .map_err(|_| "ML-KEM-768 decapsulate failed".to_string())?;
            let ss_x25519: Zeroizing<Vec<u8>> = agree_ephemeral(
                server_x_priv,
                &UnparsedPublicKey::new(&X25519, client_x25519),
                "X25519 agreement failed".to_string(),
                |km| Ok(Zeroizing::new(km.to_vec())),
            )?;

            let ss_x_arr: Zeroizing<[u8; X25519_PK_LEN]> = Zeroizing::new(
                ss_x25519
                    .as_slice()
                    .try_into()
                    .map_err(|_| "PQ5 ss_x25519 len mismatch".to_string())?,
            );
            let server_ek_arr: [u8; ML_KEM_768_EK_LEN] = ek_bytes
                .as_ref()
                .try_into()
                .map_err(|_| "PQ5 server ek len mismatch".to_string())?;
            let server_x_arr: [u8; X25519_PK_LEN] = server_x_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "PQ5 server x25519 len mismatch".to_string())?;
            let client_x_arr: [u8; X25519_PK_LEN] = client_x25519
                .try_into()
                .map_err(|_| "PQ5 client x25519 len mismatch".to_string())?;
            let (hdr_aad, k_hdr_s2c, k_hdr_c2s) = derive_pq5_hdr_keys(
                &chain_id_hash,
                &server_ek_arr,
                &server_x_arr,
                client_ct,
                &client_x_arr,
                ss_pq.as_ref(),
                &*ss_x_arr,
            );
            let hdr_cipher_s2c = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_s2c));
            let hdr_cipher_c2s = ChaCha20Poly1305::new(Key::from_slice(&*k_hdr_c2s));

            // Server authenticates FIRST
            let my_pk = my_kp.public_key_bytes();
            let mut srv_auth_in = Vec::with_capacity(32 + 4 + ML_DSA_65_PK_BYTES);
            srv_auth_in.extend_from_slice(&hdr_aad);
            srv_auth_in.extend_from_slice(&my_index_u32.to_le_bytes());
            srv_auth_in.extend_from_slice(&my_pk);
            let server_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v5-server-auth", &srv_auth_in);
            let _sign_permit = tokio::time::timeout(
                PQ_PRE_AUTH_READ_TIMEOUT,
                PRE_AUTH_SIGN_SEM.acquire(),
            )
            .await
            .map_err(|_| "PQ5 pre-auth sign semaphore timed out".to_string())?
            .map_err(|_| "PQ5 pre-auth sign semaphore closed".to_string())?;
            let kp_clone = my_kp.clone();
            let server_sig = tokio::task::spawn_blocking(move || kp_clone.sign(&server_auth_msg))
                .await
                .map_err(|_| "server ML-DSA-65 sign panicked".to_string())?
                .map_err(|e| format!("server ML-DSA-65 sign failed: {e}"))?;
            drop(_sign_permit);
            let mut server_payload = Vec::with_capacity(4 + ML_DSA_65_SIG_BYTES);
            server_payload.extend_from_slice(&my_index_u32.to_le_bytes());
            server_payload.extend_from_slice(&server_sig);
            let enc_srv = hdr_cipher_s2c
                .encrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &server_payload,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "encrypt PQ5 server auth failed".to_string())?;
            let slen = u32::try_from(enc_srv.len())
                .map_err(|_| "PQ5 server auth len overflow".to_string())?;
            stream
                .write_all(&slen.to_le_bytes())
                .await
                .map_err(|e| format!("write PQ5 ServerAuth len: {e}"))?;
            stream
                .write_all(&enc_srv)
                .await
                .map_err(|e| format!("write PQ5 ServerAuth body: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("flush PQ5 ServerAuth: {e}"))?;

            let mut clen_buf = [0u8; 4];
            tokio::time::timeout(
                PQ_PRE_AUTH_READ_TIMEOUT,
                stream.read_exact(&mut clen_buf),
            )
            .await
            .map_err(|_| "read PQ5 ClientAuth len timed out".to_string())?
            .map_err(|e| format!("read PQ5 ClientAuth len: {e}"))?;
            let clen = u32::from_le_bytes(clen_buf) as usize;
            if clen != 4 + ML_DSA_65_SIG_BYTES + 16 {
                return Err(format!("unexpected PQ5 ClientAuth len: {clen}"));
            }
            let mut c_enc = vec![0u8; clen];
            tokio::time::timeout(
                PQ_PRE_AUTH_READ_TIMEOUT,
                stream.read_exact(&mut c_enc),
            )
            .await
            .map_err(|_| "read PQ5 ClientAuth body timed out".to_string())?
            .map_err(|e| format!("read PQ5 ClientAuth body: {e}"))?;
            let client_plain = hdr_cipher_c2s
                .decrypt(
                    Nonce::from_slice(&seq_nonce(0)),
                    Payload {
                        msg: &c_enc,
                        aad: &hdr_aad,
                    },
                )
                .map_err(|_| "decrypt PQ5 ClientAuth failed".to_string())?;
            if client_plain.len() != 4 + ML_DSA_65_SIG_BYTES {
                return Err(format!(
                    "PQ5 ClientAuth plaintext len {} != {}",
                    client_plain.len(),
                    4 + ML_DSA_65_SIG_BYTES
                ));
            }
            let client_index = u32::from_le_bytes([
                client_plain[0],
                client_plain[1],
                client_plain[2],
                client_plain[3],
            ]) as usize;
            if client_index >= peer_pks.len() || client_index == my_index {
                return Err(format!("invalid PQ5 client_index {client_index}"));
            }
            let (transcript, key_c2s, key_s2c) = derive_pq5_session_keys(
                &chain_id_hash,
                my_index_u32,
                client_index as u32,
                &my_pk,
                &peer_pks[client_index],
                ss_pq.as_ref(),
                &ss_x25519,
                ek_bytes.as_ref(),
                &server_x_bytes,
                client_ct,
                client_x25519,
            );
            let client_sig: [u8; ML_DSA_65_SIG_BYTES] = client_plain[4..]
                .try_into()
                .map_err(|_| "invalid PQ5 client sig len".to_string())?;
            let client_auth_msg = blake3_hash(b"penumbra2-pq-p2p-v5-client-auth", &transcript);
            if !verify_mldsa65(&peer_pks[client_index], &client_auth_msg, &client_sig) {
                return Err("PQ5 client failed ML-DSA-65 identity verification".to_string());
            }

            let (r_half, w_half) = stream.into_split();
            Ok(Self {
                peer_index: client_index,
                writer: PqAuthWriter {
                    peer_index: client_index,
                    writer: w_half,
                    transcript,
                    cipher: ChaCha20Poly1305::new(Key::from_slice(&*key_s2c)),
                    seq: 1,
                },
                reader: PqAuthReader {
                    peer_index: client_index,
                    reader: r_half,
                    transcript,
                    cipher: ChaCha20Poly1305::new(Key::from_slice(&*key_c2s)),
                    seq: 1,
                },
            })
        })
        .await
        .map_err(|_| "PQ5 server handshake timed out".to_string())?
    }
}

/// Simple per-peer 1-second window frame & byte rate limiter (DoS guard on persistent streams).
///
/// Tracks a decaying `consecutive_violations` counter internally so alternating
/// `7 bad + 1 good` bursts cannot evade disconnect indefinitely.
pub struct PeerRateLimiter {
    window_start: Instant,
    frames: u32,
    bytes: usize,
    max_frames_per_sec: u32,
    max_bytes_per_sec: usize,
    consecutive_violations: u32,
}

impl PeerRateLimiter {
    pub fn new(max_frames_per_sec: u32, max_bytes_per_sec: usize) -> Self {
        Self {
            window_start: Instant::now(),
            frames: 0,
            bytes: 0,
            max_frames_per_sec,
            max_bytes_per_sec,
            consecutive_violations: 0,
        }
    }

    pub fn consecutive_violations(&self) -> u32 {
        self.consecutive_violations
    }

    pub fn should_disconnect(&self, max_violations: u32) -> bool {
        self.consecutive_violations >= max_violations
    }

    pub fn allow(&mut self, frame_bytes: usize) -> bool {
        if self.window_start.elapsed().as_secs() >= 1 {
            self.window_start = Instant::now();
            self.frames = 0;
            self.bytes = 0;
        }
        if self.frames >= self.max_frames_per_sec
            || self.bytes.saturating_add(frame_bytes) > self.max_bytes_per_sec
        {
            self.consecutive_violations = self.consecutive_violations.saturating_add(1);
            return false;
        }
        self.frames += 1;
        self.bytes = self.bytes.saturating_add(frame_bytes);
        // Gradual decay instead of reset-to-zero so `7 bad + 1 good` cannot evade disconnect.
        self.consecutive_violations = self.consecutive_violations.saturating_sub(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_x25519_ml_kem_768_p2p_roundtrip_and_tamper_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let secret_msg = b"validator-frost-share-and-zoda-shard-secret-payload".to_vec();

        // 1. Valid PQ encrypted roundtrip
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            accept_pq_encrypted_frame(&mut s, 1024 * 1024).await
        });
        let mut client = TcpStream::connect(addr).await.expect("connect");
        send_pq_encrypted_frame(&mut client, &secret_msg)
            .await
            .expect("send pq");
        let decrypted = srv.await.expect("join").expect("accept pq");
        assert_eq!(decrypted, secret_msg);

        // 2. Verify 1-bit ciphertext tamper is rejected by AEAD!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let srv2 = tokio::spawn(async move {
            let (mut s, _) = listener2.accept().await.expect("accept2");
            accept_pq_encrypted_frame(&mut s, 1024 * 1024).await
        });
        let mut c2 = TcpStream::connect(addr2).await.expect("connect2");
        let mut hello = vec![0u8; SERVER_HELLO_LEN];
        c2.read_exact(&mut hello).await.expect("read hello");
        let ek = EncapsulationKey::new(&ML_KEM_768, &hello[4..4 + ML_KEM_768_EK_LEN]).expect("ek");
        let (ct, _) = ek.encapsulate().expect("encap");
        let mut bad = Vec::new();
        bad.extend_from_slice(&MAGIC_CLIENT_FINISH);
        bad.extend_from_slice(ct.as_ref());
        bad.extend_from_slice(&[7u8; X25519_PK_LEN]);
        bad.extend_from_slice(&32u32.to_le_bytes());
        bad.extend_from_slice(&[0xAAu8; 32]); // forged ciphertext
        c2.write_all(&bad).await.expect("write bad");
        let res = srv2.await.expect("join2");
        assert!(res.is_err(), "forged PQ frame MUST be rejected");
    }

    #[tokio::test]
    async fn test_persistent_bonsai_authenticated_stream_and_imposter_rejection() {
        let kp0 = BonsaiKeyPair::from_seed(&[0x11u8; 32]);
        let kp1 = BonsaiKeyPair::from_seed(&[0x22u8; 32]);
        let imposter = BonsaiKeyPair::from_seed(&[0x99u8; 32]);
        let pks = vec![kp0.pk.to_bytes(), kp1.pk.to_bytes()];
        let chain_id = [0xA1u8; 32];

        // 1. Valid mutually Bonsai-authenticated persistent stream carrying 20 multiplexed frames.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_kp = kp0.clone();
        let srv_pks = pks.clone();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            let mut sess = PqAuthSession::accept_server(s, 0, &srv_kp, &srv_pks, &chain_id)
                .await
                .expect("accept authenticated peer");
            assert_eq!(sess.peer_index, 1);
            for i in 0..20u32 {
                let msg = sess.reader.recv_frame(1024 * 1024).await.expect("recv");
                assert_eq!(msg, format!("frame-{i}").as_bytes());
            }
            sess.writer
                .send_frame(b"server-ack-all-20")
                .await
                .expect("send ack");
        });

        let c_stream = TcpStream::connect(addr).await.expect("connect");
        let mut c_sess = PqAuthSession::connect_client(c_stream, 1, 0, &kp1, &pks, &chain_id)
            .await
            .expect("connect authenticated peer");
        assert_eq!(c_sess.peer_index, 0);
        for i in 0..20u32 {
            c_sess
                .writer
                .send_frame(format!("frame-{i}").as_bytes())
                .await
                .expect("send frame");
        }
        let ack = c_sess
            .reader
            .recv_frame(1024 * 1024)
            .await
            .expect("recv ack");
        assert_eq!(ack, b"server-ack-all-20");
        srv_task.await.expect("join");

        // 2. Imposter claiming validator index 1 with wrong Bonsai key MUST be rejected!
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let srv_kp2 = kp0.clone();
        let srv_pks2 = pks.clone();
        let srv_task2 = tokio::spawn(async move {
            let (s, _) = listener2.accept().await.expect("accept2");
            PqAuthSession::accept_server(s, 0, &srv_kp2, &srv_pks2, &chain_id).await
        });
        let imp_stream = TcpStream::connect(addr2).await.expect("connect2");
        let imp_res = PqAuthSession::connect_client(imp_stream, 1, 0, &imposter, &pks, &chain_id).await;
        assert!(
            srv_task2.await.expect("join2").is_err(),
            "server must reject imposter Bonsai signature"
        );
        // Server authenticates first in 2-RTT PQ4, so the imposter finishes sending ClientAuth
        // and is then immediately disconnected by the server on recv.
        if let Ok(mut imp_sess) = imp_res {
            assert!(
                imp_sess.reader.recv_frame(1024 * 1024).await.is_err(),
                "server must close connection without sending frames to imposter client"
            );
        }

        // 3. Imposter SERVER must be rejected by client BEFORE client signs anything!
        let listener3 = TcpListener::bind("127.0.0.1:0").await.expect("bind3");
        let addr3 = listener3.local_addr().expect("addr3");
        let imp_srv = imposter.clone();
        let srv_pks3 = pks.clone();
        let srv_task3 = tokio::spawn(async move {
            let (s, _) = listener3.accept().await.expect("accept3");
            PqAuthSession::accept_server(s, 0, &imp_srv, &srv_pks3, &chain_id).await
        });
        let c_stream3 = TcpStream::connect(addr3).await.expect("connect3");
        let c_res3 = PqAuthSession::connect_client(c_stream3, 1, 0, &kp1, &pks, &chain_id).await;
        assert!(c_res3.is_err(), "client must reject imposter server before signing");
        assert!(
            srv_task3.await.expect("join3").is_err(),
            "imposter server must not receive valid client auth"
        );
    }

    #[tokio::test]
    async fn test_pq3_rejects_self_dial_and_oob_indices() {
        let kp0 = BonsaiKeyPair::from_seed(&[0x31u8; 32]);
        let kp1 = BonsaiKeyPair::from_seed(&[0x32u8; 32]);
        let pks = vec![kp0.pk.to_bytes(), kp1.pk.to_bytes()];
        let chain_id = [0xA2u8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        // Self-dial (`my_index == expected_peer_index`) MUST fail immediately.
        let s1 = TcpStream::connect(addr).await.expect("connect");
        assert!(PqAuthSession::connect_client(s1, 0, 0, &kp0, &pks, &chain_id)
            .await
            .is_err());
        // Out-of-bounds `my_index` or `expected_peer_index` MUST fail immediately.
        let s2 = TcpStream::connect(addr).await.expect("connect2");
        assert!(PqAuthSession::connect_client(s2, 2, 0, &kp0, &pks, &chain_id)
            .await
            .is_err());
        let s3 = TcpStream::connect(addr).await.expect("connect3");
        assert!(PqAuthSession::connect_client(s3, 0, 2, &kp0, &pks, &chain_id)
            .await
            .is_err());
    }

    #[test]
    fn test_pq3_transcript_binds_static_bonsai_pks() {
        let spk_a = [0x11u8; BONSAI_PK_BYTES];
        let spk_b = [0x22u8; BONSAI_PK_BYTES];
        let cpk_a = [0x33u8; BONSAI_PK_BYTES];
        let cpk_b = [0x44u8; BONSAI_PK_BYTES];
        let ek = [1u8; ML_KEM_768_EK_LEN];
        let ct = [2u8; ML_KEM_768_CT_LEN];
        let sx = [3u8; X25519_PK_LEN];
        let cx = [4u8; X25519_PK_LEN];
        let ss = [5u8; 32];
        let chain_a = [0xA1u8; 32];
        let chain_b = [0xB2u8; 32];

        let t_base = derive_auth_session_keys(&chain_a, 0, 1, &spk_a, &cpk_a, &ss, &ss, &ek, &sx, &ct, &cx);
        let t_srv = derive_auth_session_keys(&chain_a, 0, 1, &spk_b, &cpk_a, &ss, &ss, &ek, &sx, &ct, &cx);
        let t_cli = derive_auth_session_keys(&chain_a, 0, 1, &spk_a, &cpk_b, &ss, &ss, &ek, &sx, &ct, &cx);
        let t_chain = derive_auth_session_keys(&chain_b, 0, 1, &spk_a, &cpk_a, &ss, &ss, &ek, &sx, &ct, &cx);

        assert_ne!(t_base.0, t_srv.0, "transcript must bind server Bonsai pk");
        assert_ne!(t_base.1, t_srv.1, "c2s key must bind server Bonsai pk");
        assert_ne!(t_base.2, t_srv.2, "s2c key must bind server Bonsai pk");
        assert_ne!(t_base.0, t_cli.0, "transcript must bind client Bonsai pk");
        assert_ne!(t_base.1, t_cli.1, "c2s key must bind client Bonsai pk");
        assert_ne!(t_base.2, t_cli.2, "s2c key must bind client Bonsai pk");
        assert_ne!(t_base.0, t_chain.0, "transcript must bind chain_id_hash");
        assert_ne!(t_base.1, t_chain.1, "c2s key must bind chain_id_hash");
        assert_ne!(t_base.2, t_chain.2, "s2c key must bind chain_id_hash");
    }

    #[tokio::test]
    async fn test_pq3_failed_decrypt_preserves_rx_seq() {
        let kp0 = BonsaiKeyPair::from_seed(&[0x41u8; 32]);
        let kp1 = BonsaiKeyPair::from_seed(&[0x42u8; 32]);
        let pks = vec![kp0.pk.to_bytes(), kp1.pk.to_bytes()];
        let chain_id = [0xA3u8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_kp = kp0.clone();
        let srv_pks = pks.clone();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            let mut sess = PqAuthSession::accept_server(s, 0, &srv_kp, &srv_pks, &chain_id)
                .await
                .expect("accept");
            assert_eq!(sess.reader.seq, 1);
            // Tampered ciphertext MUST return Err and leave `sess.reader.seq == 1`.
            assert!(sess.reader.recv_frame(1024 * 1024).await.is_err());
            assert_eq!(sess.reader.seq, 1, "failed decrypt must not advance rx seq");
        });

        let c_stream = TcpStream::connect(addr).await.expect("connect");
        let mut c_sess = PqAuthSession::connect_client(c_stream, 1, 0, &kp1, &pks, &chain_id)
            .await
            .expect("connect");
        // Write a forged encrypted frame (length 32 + 32 junk bytes).
        let mut forged = Vec::with_capacity(36);
        forged.extend_from_slice(&32u32.to_le_bytes());
        forged.extend_from_slice(&[0xEEu8; 32]);
        c_sess.writer.writer.write_all(&forged).await.expect("write");
        c_sess.writer.writer.flush().await.expect("flush");
        srv_task.await.expect("join");
    }

    #[tokio::test]
    async fn test_pq4_frame_bucket_padding_hides_small_message_lengths() {
        let kp0 = BonsaiKeyPair::from_seed(&[0x51u8; 32]);
        let kp1 = BonsaiKeyPair::from_seed(&[0x52u8; 32]);
        let pks = vec![kp0.pk.to_bytes(), kp1.pk.to_bytes()];
        let chain_id = [0xA4u8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_kp = kp0.clone();
        let srv_pks = pks.clone();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            let mut sess = PqAuthSession::accept_server(s, 0, &srv_kp, &srv_pks, &chain_id)
                .await
                .expect("accept");
            // Read raw wire lengths for 1-byte and 200-byte frames — BOTH must be 256 + 16 = 272 bytes!
            for _ in 0..2 {
                let mut len_buf = [0u8; 4];
                sess.reader.reader.read_exact(&mut len_buf).await.expect("len");
                let ct_len = u32::from_le_bytes(len_buf) as usize;
                assert_eq!(ct_len, PQ_FRAME_PAD_BUCKET + 16);
                let mut body = vec![0u8; ct_len];
                sess.reader.reader.read_exact(&mut body).await.expect("body");
            }
        });

        let c_stream = TcpStream::connect(addr).await.expect("connect");
        let mut c_sess = PqAuthSession::connect_client(c_stream, 1, 0, &kp1, &pks, &chain_id)
            .await
            .expect("connect");
        c_sess.writer.send_frame(&[0xAAu8; 1]).await.expect("send 1");
        c_sess
            .writer
            .send_frame(&[0xBBu8; 200])
            .await
            .expect("send 200");
        srv_task.await.expect("join");
    }

    #[tokio::test]
    async fn test_pq5_mldsa65_authenticated_stream_and_imposter_rejection() {
        let kp0 = MlDsa65KeyPair::from_seed(&[0x61u8; 32]);
        let kp1 = MlDsa65KeyPair::from_seed(&[0x62u8; 32]);
        let imposter = MlDsa65KeyPair::from_seed(&[0x99u8; 32]);
        let pks = vec![kp0.public_key_bytes(), kp1.public_key_bytes()];
        let chain_id = [0xA5u8; 32];

        // 1. Valid mutually ML-DSA-65 authenticated stream
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_kp = kp0.clone();
        let srv_pks = pks.clone();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            let mut sess = PqAuthSession::accept_server_mldsa65(s, 0, &srv_kp, &srv_pks, &chain_id)
                .await
                .expect("accept pq5");
            let msg = sess.reader.recv_frame(1024).await.expect("recv");
            assert_eq!(msg, b"hello-pq5-mldsa65");
            sess.writer.send_frame(b"ack-pq5").await.expect("send ack");
        });
        let c_stream = TcpStream::connect(addr).await.expect("connect");
        let mut c_sess = PqAuthSession::connect_client_mldsa65(c_stream, 1, 0, &kp1, &pks, &chain_id)
            .await
            .expect("connect pq5");
        c_sess.writer.send_frame(b"hello-pq5-mldsa65").await.expect("send");
        assert_eq!(c_sess.reader.recv_frame(1024).await.expect("ack"), b"ack-pq5");
        srv_task.await.expect("join");

        // 2. Imposter server rejected BEFORE client signs
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind2");
        let addr2 = listener2.local_addr().expect("addr2");
        let imp_srv = imposter.clone();
        let srv_pks2 = pks.clone();
        let srv_task2 = tokio::spawn(async move {
            let (s, _) = listener2.accept().await.expect("accept2");
            PqAuthSession::accept_server_mldsa65(s, 0, &imp_srv, &srv_pks2, &chain_id).await
        });
        let c_stream2 = TcpStream::connect(addr2).await.expect("connect2");
        assert!(PqAuthSession::connect_client_mldsa65(c_stream2, 1, 0, &kp1, &pks, &chain_id)
            .await
            .is_err());
        assert!(srv_task2.await.expect("join2").is_err());

        // 3. Imposter client rejected by server
        let listener3 = TcpListener::bind("127.0.0.1:0").await.expect("bind3");
        let addr3 = listener3.local_addr().expect("addr3");
        let srv_kp3 = kp0.clone();
        let srv_pks3 = pks.clone();
        let srv_task3 = tokio::spawn(async move {
            let (s, _) = listener3.accept().await.expect("accept3");
            PqAuthSession::accept_server_mldsa65(s, 0, &srv_kp3, &srv_pks3, &chain_id).await
        });
        let imp_stream = TcpStream::connect(addr3).await.expect("connect3");
        let imp_res = PqAuthSession::connect_client_mldsa65(imp_stream, 1, 0, &imposter, &pks, &chain_id).await;
        assert!(srv_task3.await.expect("join3").is_err());
        if let Ok(mut imp_sess) = imp_res {
            assert!(imp_sess.reader.recv_frame(1024).await.is_err());
        }
    }

    #[tokio::test]
    async fn test_pq4_and_pq5_mismatched_chain_id_fails_handshake() {
        let chain_a = [0x11u8; 32];
        let chain_b = [0x22u8; 32];

        // PQ4 mismatch
        let bkp0 = BonsaiKeyPair::from_seed(&[0x71u8; 32]);
        let bkp1 = BonsaiKeyPair::from_seed(&[0x72u8; 32]);
        let bpks = vec![bkp0.pk.to_bytes(), bkp1.pk.to_bytes()];
        let l4 = TcpListener::bind("127.0.0.1:0").await.expect("bind4");
        let a4 = l4.local_addr().expect("addr4");
        let s4_kp = bkp0.clone();
        let s4_pks = bpks.clone();
        let srv4 = tokio::spawn(async move {
            let (s, _) = l4.accept().await.expect("accept4");
            PqAuthSession::accept_server(s, 0, &s4_kp, &s4_pks, &chain_a).await
        });
        let c4 = TcpStream::connect(a4).await.expect("connect4");
        assert!(
            PqAuthSession::connect_client(c4, 1, 0, &bkp1, &bpks, &chain_b)
                .await
                .is_err(),
            "PQ4 handshake must fail on mismatched chain_id_hash"
        );
        assert!(srv4.await.expect("join4").is_err());

        // PQ5 mismatch
        let mkp0 = MlDsa65KeyPair::from_seed(&[0x81u8; 32]);
        let mkp1 = MlDsa65KeyPair::from_seed(&[0x82u8; 32]);
        let mpks = vec![mkp0.public_key_bytes(), mkp1.public_key_bytes()];
        let l5 = TcpListener::bind("127.0.0.1:0").await.expect("bind5");
        let a5 = l5.local_addr().expect("addr5");
        let s5_kp = mkp0.clone();
        let s5_pks = mpks.clone();
        let srv5 = tokio::spawn(async move {
            let (s, _) = l5.accept().await.expect("accept5");
            PqAuthSession::accept_server_mldsa65(s, 0, &s5_kp, &s5_pks, &chain_a).await
        });
        let c5 = TcpStream::connect(a5).await.expect("connect5");
        assert!(
            PqAuthSession::connect_client_mldsa65(c5, 1, 0, &mkp1, &mpks, &chain_b)
                .await
                .is_err(),
            "PQ5 handshake must fail on mismatched chain_id_hash"
        );
        assert!(srv5.await.expect("join5").is_err());
    }

    #[test]
    fn test_pq4_hdr_keys_are_directional() {
        let (aad, k_s2c, k_c2s) = derive_pq4_hdr_keys(
            &[0x09; 32],
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 16],
            &[0x44; 32],
            &[0x55; 16],
            &[0x66; 32],
        );
        assert_ne!(k_s2c.as_slice(), k_c2s.as_slice());
        assert_ne!(k_s2c.as_slice(), &aad);
        assert_ne!(k_c2s.as_slice(), &aad);
    }

    #[test]
    fn test_per_ip_handshake_limiter_isolates_saturating_ip() {
        let ip_a: std::net::IpAddr = "198.51.100.10".parse().unwrap();
        let ip_b: std::net::IpAddr = "198.51.100.20".parse().unwrap();
        let ip_val: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let limiter = std::sync::Arc::new(PerIpHandshakeLimiter::new(
            MAX_CONCURRENT_HANDSHAKES_PER_IP,
            [ip_val],
        ));

        let mut guards_a = Vec::new();
        for _ in 0..MAX_CONCURRENT_HANDSHAKES_PER_IP {
            guards_a.push(limiter.try_acquire(ip_a).expect("ip_a within cap"));
        }
        assert!(
            limiter.try_acquire(ip_a).is_none(),
            "ip_a exceeding per-IP cap MUST be rejected"
        );

        // ip_b is completely unaffected by ip_a saturation.
        let mut guards_b = Vec::new();
        for _ in 0..MAX_CONCURRENT_HANDSHAKES_PER_IP {
            guards_b.push(limiter.try_acquire(ip_b).expect("ip_b unaffected by ip_a"));
        }
        assert!(limiter.try_acquire(ip_b).is_none());

        // Exempt validator IP bypasses per-IP cap.
        let mut guards_v = Vec::new();
        for _ in 0..(MAX_CONCURRENT_HANDSHAKES_PER_IP + 2) {
            guards_v.push(limiter.try_acquire(ip_val).expect("exempt validator IP"));
        }

        // Dropping one permit for ip_a immediately frees a slot and dropping all clears map entry.
        guards_a.pop();
        assert!(limiter.try_acquire(ip_a).is_some());
        drop(guards_a);
        assert_eq!(limiter.active_count(ip_a), 0);
        drop(guards_b);
        assert_eq!(limiter.active_count(ip_b), 0);
        drop(guards_v);
    }

    #[test]
    fn test_per_ip_handshake_limiter_canonicalizes_v4_mapped_v6() {
        let lo_v4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let lo_mapped: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let doc_v4: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let doc_mapped: std::net::IpAddr = "::ffff:192.0.2.1".parse().unwrap();

        let limiter = std::sync::Arc::new(PerIpHandshakeLimiter::new(2, [lo_v4]));
        // Exemption keyed by IPv4 also applies to its IPv4-mapped IPv6 form.
        let mut lo_guards = Vec::new();
        for _ in 0..4 {
            lo_guards.push(limiter.try_acquire(lo_mapped).expect("mapped loopback exempt"));
        }
        assert_eq!(limiter.active_count(lo_v4), 0);
        assert_eq!(limiter.active_count(lo_mapped), 0);
        drop(lo_guards);

        // Non-exempt IPv4 and its IPv4-mapped IPv6 form share the exact same bucket.
        let g1 = limiter.try_acquire(doc_v4).expect("slot 1 via v4");
        let g2 = limiter.try_acquire(doc_mapped).expect("slot 2 via mapped v6");
        assert!(
            limiter.try_acquire(doc_v4).is_none(),
            "v4 must be capped by slots held via ::ffff:v4"
        );
        assert!(
            limiter.try_acquire(doc_mapped).is_none(),
            "::ffff:v4 must share the same canonical bucket as v4"
        );
        assert_eq!(limiter.active_count(doc_v4), 2);
        assert_eq!(limiter.active_count(doc_mapped), 2);
        drop(g1);
        assert_eq!(limiter.active_count(doc_v4), 1);
        drop(g2);
        assert_eq!(limiter.active_count(doc_mapped), 0);
    }

    #[tokio::test]
    async fn test_pre_auth_client_finish_timeout_is_tight() {
        let kp0 = BonsaiKeyPair::from_seed(&[0x91u8; 32]);
        let kp1 = BonsaiKeyPair::from_seed(&[0x92u8; 32]);
        let pks = vec![kp0.pk.to_bytes(), kp1.pk.to_bytes()];
        let chain_id = [0xA9u8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let start = Instant::now();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            PqAuthSession::accept_server(s, 0, &kp0, &pks, &chain_id).await
        });

        // Connect and stall without sending ClientFinish.
        let mut c = TcpStream::connect(addr).await.expect("connect");
        let mut hello = vec![0u8; AUTH_SERVER_HELLO_LEN];
        c.read_exact(&mut hello).await.expect("read server hello");
        let res = srv_task.await.expect("join");
        let elapsed = start.elapsed();
        assert!(res.is_err(), "stalling pre-auth client must time out");
        assert!(
            res.err().unwrap_or_default().contains("timed out"),
            "expected timeout error"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "pre-auth ClientFinish timeout must be ~2s, took {elapsed:?}"
        );
    }

    #[test]
    fn test_rate_limiter_decays_consecutive_violations() {
        // Max 1 frame/sec so immediate subsequent frames fail.
        let mut rl = PeerRateLimiter::new(1, 1024);
        assert!(rl.allow(100));
        assert_eq!(rl.consecutive_violations(), 0);

        // 7 bad frames -> violations = 7 (just below disconnect threshold 8).
        for i in 1..=7 {
            assert!(!rl.allow(100));
            assert_eq!(rl.consecutive_violations(), i);
            assert!(!rl.should_disconnect(8));
        }

        // Wait for next 1-second window so 1 good frame passes; violations MUST only decay by 1.
        std::thread::sleep(Duration::from_millis(1050));
        assert!(rl.allow(100));
        assert_eq!(
            rl.consecutive_violations(),
            6,
            "1 good frame must NOT reset consecutive_violations to 0"
        );

        // 2 more bad frames reach 8 -> disconnect triggered!
        assert!(!rl.allow(100));
        assert_eq!(rl.consecutive_violations(), 7);
        assert!(!rl.should_disconnect(8));
        assert!(!rl.allow(100));
        assert_eq!(rl.consecutive_violations(), 8);
        assert!(rl.should_disconnect(8));
    }

    #[tokio::test]
    async fn test_recv_frame_rate_limited_rejects_before_alloc() {
        let kp0 = BonsaiKeyPair::from_seed(&[0xA1u8; 32]);
        let kp1 = BonsaiKeyPair::from_seed(&[0xA2u8; 32]);
        let pks = vec![kp0.pk.to_bytes(), kp1.pk.to_bytes()];
        let chain_id = [0xAAu8; 32];

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_kp = kp0.clone();
        let srv_pks = pks.clone();
        let srv_task = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            let mut sess = PqAuthSession::accept_server(s, 0, &srv_kp, &srv_pks, &chain_id)
                .await
                .expect("accept");
            let limiter = std::sync::Mutex::new(PeerRateLimiter::new(10, 1024));
            let res = sess
                .reader
                .recv_frame_rate_limited(32 * 1024 * 1024, &limiter, 8)
                .await;
            let violations = limiter.lock().unwrap().consecutive_violations();
            (res, violations)
        });

        let c_stream = TcpStream::connect(addr).await.expect("connect");
        let mut c_sess = PqAuthSession::connect_client(c_stream, 1, 0, &kp1, &pks, &chain_id)
            .await
            .expect("connect");
        // Send ONLY a 4-byte length prefix claiming a 16 MiB frame (zero body bytes sent!).
        // If recv_frame_rate_limited waited to allocate/read the body, it would hang or fail
        // with EOF instead of returning a pre-alloc rate-limit error immediately.
        let claimed_len: u32 = 16 * 1024 * 1024;
        c_sess
            .writer
            .writer
            .write_all(&claimed_len.to_le_bytes())
            .await
            .expect("write length prefix");
        c_sess.writer.writer.flush().await.expect("flush");

        let (res, violations) = tokio::time::timeout(Duration::from_secs(2), srv_task)
            .await
            .expect("pre-alloc rate limit must return immediately without reading body")
            .expect("join");
        let err = res.expect_err("oversized rate-limited frame MUST be rejected");
        assert!(
            err.contains("rate-limited PQ4 frame before alloc"),
            "unexpected error: {err}"
        );
        assert_eq!(violations, 1);
    }
}
