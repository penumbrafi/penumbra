//! Persistent `penumbra-2` PQ wallet with automatic note tracking & coin selection.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::keys::{asset_id_from_denom, AssetId, PqAddress, PqNote, PqSpendKey};
use crate::tx::SpendPlan;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrackedNote {
    pub denom: String,
    pub note: PqNote,
    pub position: u64,
    pub spent: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PqWalletFile {
    pub seed_hex: String,
    pub next_diversifier: u32,
    pub notes: Vec<TrackedNote>,
}

impl std::fmt::Debug for PqWalletFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqWalletFile")
            .field("seed_hex", &"[REDACTED]")
            .field("next_diversifier", &self.next_diversifier)
            .field("notes_len", &self.notes.len())
            .finish()
    }
}

impl zeroize::Zeroize for PqWalletFile {
    fn zeroize(&mut self) {
        self.seed_hex.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for PqWalletFile {}

impl Drop for PqWalletFile {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seed_hex);
    }
}

impl PqWalletFile {
    pub fn generate_new(seed: [u8; 32]) -> Self {
        let mut hex_str = String::with_capacity(64);
        for b in seed {
            use std::fmt::Write;
            let _ = write!(&mut hex_str, "{b:02x}");
        }
        Self {
            seed_hex: hex_str,
            next_diversifier: 1,
            notes: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        use std::io::Read as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // O_NOFOLLOW across Linux (0o400000) and BSD/macOS (0x0100).
            #[cfg(any(target_os = "linux", target_os = "android"))]
            const O_NOFOLLOW: i32 = 0o400000;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            const O_NOFOLLOW: i32 = 0x0100;
            opts.custom_flags(O_NOFOLLOW);
        }
        let mut file = opts.open(path).map_err(|e| format!("open wallet: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("stat wallet: {e}"))?;
        if !meta.is_file() {
            return Err("refusing to load wallet: not a regular file".to_string());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "refusing to load wallet with insecure permissions {:04o} (expected no group/other access)",
                    mode & 0o777
                ));
            }
        }
        let mut txt = zeroize::Zeroizing::new(String::new());
        file.read_to_string(&mut txt)
            .map_err(|e| format!("read wallet: {e}"))?;
        serde_json::from_str(&txt).map_err(|e| format!("parse wallet: {e}"))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir wallet dir: {e}"))?;
        }
        let txt = zeroize::Zeroizing::new(
            serde_json::to_string_pretty(self).map_err(|e| format!("encode wallet: {e}"))?,
        );
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("wallet.json");
        let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}.{seq}", std::process::id()));
        let write_res = (|| -> Result<(), String> {
            use std::io::Write as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                const O_NOFOLLOW: i32 = 0o400000;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                const O_NOFOLLOW: i32 = 0x0100;
                opts.mode(0o600).custom_flags(O_NOFOLLOW);
            }
            let mut f = opts
                .open(&tmp_path)
                .map_err(|e| format!("create wallet tmp: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                f.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod wallet tmp: {e}"))?;
            }
            f.write_all(txt.as_bytes())
                .map_err(|e| format!("write wallet tmp: {e}"))?;
            f.sync_all().map_err(|e| format!("sync wallet tmp: {e}"))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("commit wallet file: {e}"));
        }
        Ok(())
    }

    pub fn spend_key(&self) -> Result<PqSpendKey, String> {
        let bytes = hex_decode_32_zeroizing(&self.seed_hex)?;
        Ok(PqSpendKey::from_seed_ref(&*bytes))
    }

    pub fn default_address(&self) -> Result<PqAddress, String> {
        Ok(self.spend_key()?.address(0))
    }

    pub fn next_address(&mut self) -> Result<PqAddress, String> {
        let idx = self.next_diversifier;
        self.next_diversifier = self
            .next_diversifier
            .checked_add(1)
            .ok_or_else(|| "diversifier index overflow".to_string())?;
        Ok(self.spend_key()?.address(idx))
    }

    pub fn record_note(&mut self, denom: &str, note: PqNote, position: u64) {
        let cm = note.commitment();
        if self
            .notes
            .iter()
            .any(|n| n.position == position && n.note.commitment() == cm)
        {
            return;
        }
        self.notes.push(TrackedNote {
            denom: denom.to_string(),
            note,
            position,
            spent: false,
        });
    }

    pub fn balances(&self) -> BTreeMap<String, u64> {
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        for tn in &self.notes {
            if !tn.spent {
                let entry = out.entry(tn.denom.clone()).or_default();
                *entry = entry.saturating_add(tn.note.amount);
            }
        }
        out
    }

    /// Select unspent notes for `denom` totaling at least `needed`, returning `(SpendPlans, selected_indices, total)`.
    /// Sorts largest-first, skips zero-amount dust, enforces `MAX_TX_SPENDS`, and avoids overflow
    /// when a single note already satisfies `needed`.
    pub fn select_notes(
        &self,
        denom: &str,
        needed: u64,
    ) -> Result<(Vec<SpendPlan>, Vec<usize>, u64), String> {
        let empty = std::collections::BTreeSet::new();
        self.select_notes_excluding(denom, needed, &empty)
    }

    pub fn select_notes_excluding(
        &self,
        denom: &str,
        needed: u64,
        excluded: &std::collections::BTreeSet<usize>,
    ) -> Result<(Vec<SpendPlan>, Vec<usize>, u64), String> {
        if needed == 0 {
            return Ok((Vec::new(), Vec::new(), 0));
        }
        let target_asset: AssetId = asset_id_from_denom(denom);
        let mut candidates: Vec<(usize, &TrackedNote)> = self
            .notes
            .iter()
            .enumerate()
            .filter(|(i, tn)| {
                !tn.spent
                    && !excluded.contains(i)
                    && tn.note.asset_id == target_asset
                    && tn.note.amount > 0
            })
            .collect();
        candidates.sort_by(|a, b| b.1.note.amount.cmp(&a.1.note.amount));

        let mut plans = Vec::new();
        let mut indices = Vec::new();
        let mut total = 0u64;
        for (i, tn) in candidates {
            if plans.len() >= crate::tx::MAX_TX_SPENDS {
                break;
            }
            let next = total
                .checked_add(tn.note.amount)
                .ok_or_else(|| "selected note sum overflows u64".to_string())?;
            total = next;
            plans.push(SpendPlan {
                note: tn.note.clone(),
                position: tn.position,
            });
            indices.push(i);
            if total >= needed {
                break;
            }
        }
        if total < needed {
            return Err(format!(
                "insufficient {denom} balance: have {total}, need {needed}"
            ));
        }
        Ok((plans, indices, total))
    }

    pub fn mark_spent(&mut self, indices: &[usize]) {
        for &i in indices {
            if let Some(tn) = self.notes.get_mut(i) {
                tn.spent = true;
            }
        }
    }
}

pub fn hex_decode_32_zeroizing(s: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!(
            "expected 64 lowercase ASCII hex chars, got {} bytes",
            s.len()
        ));
    }
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex at byte {i}"))?;
    }
    Ok(out)
}

pub fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    hex_decode_32_zeroizing(s).map(|z| *z)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_fv_regression_zero_select_dedup_and_overflow() {
        let mut w = PqWalletFile::generate_new([0x33u8; 32]);
        let addr = w.default_address().unwrap();
        let asset = asset_id_from_denom("upenumbra");

        // 1. record_note deduplicates by position (rescan safety)
        let n1 = PqNote::new(asset, 500, addr.clone(), [1u8; 32]);
        w.record_note("upenumbra", n1.clone(), 0);
        w.record_note("upenumbra", n1, 0);
        assert_eq!(w.notes.len(), 1);
        assert_eq!(w.balances()["upenumbra"], 500);

        // 2. select_notes(0) selects nothing
        let (plans, idx, total) = w.select_notes("upenumbra", 0).unwrap();
        assert!(plans.is_empty() && idx.is_empty() && total == 0);

        // 3. Largest-first select_notes satisfies u64::MAX without overflowing on smaller note 500
        w.record_note("upenumbra", PqNote::new(asset, u64::MAX, addr, [2u8; 32]), 1);
        let (big_plans, big_idx, big_total) = w.select_notes("upenumbra", u64::MAX).unwrap();
        assert_eq!(big_plans.len(), 1);
        assert_eq!(big_idx, vec![1]);
        assert_eq!(big_total, u64::MAX);
    }

    #[test]
    fn wallet_debug_redacts_seed_and_load_rejects_permissive_mode() {
        let w = PqWalletFile::generate_new([0xABu8; 32]);
        let dbg = format!("{w:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&w.seed_hex));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let path = std::env::temp_dir().join(format!(
                "penumbra2_wallet_perm_test_{}.json",
                std::process::id()
            ));
            w.save(&path).expect("save wallet with 0600");
            assert!(PqWalletFile::load(&path).is_ok());

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 0644");
            assert!(PqWalletFile::load(&path).is_err());

            // Symlink must be rejected via O_NOFOLLOW even when target is 0600.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
            let link_path = std::env::temp_dir().join(format!(
                "penumbra2_wallet_symlink_test_{}.json",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&link_path);
            std::os::unix::fs::symlink(&path, &link_path).expect("symlink");
            assert!(PqWalletFile::load(&link_path).is_err());
            let _ = std::fs::remove_file(&link_path);

            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn hex_decode_32_enforces_lowercase_ascii_hex() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(hex_decode_32(&valid).is_ok());

        // Uppercase hex must be rejected.
        let upper = "0123456789ABCDEF".repeat(4);
        assert!(hex_decode_32(&upper).is_err());
        let mut mixed = valid.clone();
        mixed.replace_range(10..11, "A");
        assert!(hex_decode_32(&mixed).is_err());

        // Non-hex ASCII and wrong lengths must be rejected.
        assert!(hex_decode_32(&"g".repeat(64)).is_err());
        assert!(hex_decode_32(&"0".repeat(63)).is_err());
        assert!(hex_decode_32(&"0".repeat(65)).is_err());
        assert!(hex_decode_32(&format!("{}a", "€".repeat(21))).is_err());
    }
}
