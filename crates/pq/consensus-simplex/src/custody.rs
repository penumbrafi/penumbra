//! Validator-set FROST custody (`pZEC` Orchard Pallas & `pBTC` Taproot BIP-340) powered by
//! `frostito` (hardened Feldman VSS DKG with Komlo-Goldberg PoK + dealerless key-preserving
//! resharing) and ZF `frost-secp256k1-tr` (audited RFC 9591 Taproot signing).

use std::collections::BTreeMap;

use frostito::compute_lagrange_coefficients;
use frostito::curve::pallas::SpendAuthPoint as PallasSpendAuth;
use frostito::curve::{CurvePoint, CurveScalar};
use frostito::dkg::{Aggregator as DkgAggregator, Dealer as DkgDealer, DkgState};
use frostito::reshare::{Aggregator as ReshareAggregator, Dealer as ReshareDealer};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CustodyError {
    #[error("frostito error: {0}")]
    Frostito(String),
    #[error("ZF frost-secp256k1-tr error: {0}")]
    ZfFrost(String),
    #[error("insufficient signers: need {needed}, got {got}")]
    InsufficientSigners { needed: usize, got: usize },
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("group key changed during reshare!")]
    GroupKeyMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustodyChain {
    /// Zcash Orchard spend-auth FROST over `Pallas` (`SpendAuthPoint`, RedPallas `Zcash_RedPallasH`).
    ZcashOrchard,
    /// Bitcoin Taproot BIP-340 FROST over `secp256k1` (`frost-secp256k1-tr`, RFC 9591).
    BitcoinTaproot,
}

impl CustodyChain {
    pub fn tag(self) -> &'static str {
        match self {
            Self::ZcashOrchard => "zcash-orchard",
            Self::BitcoinTaproot => "bitcoin-taproot",
        }
    }
}

/// Verified threshold signature artifact produced by `pd-pq custody-signer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostCustodySignature {
    pub chain: CustodyChain,
    pub epoch: u64,
    pub threshold: u32,
    pub num_validators: u32,
    pub signers: Vec<u32>,
    pub group_key_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub verified: bool,
}

// ============================================================================
// 1. Zcash Orchard (pZEC) — frostito DKG + Reshare + Threshold RedPallas Sign
// ============================================================================

type PallasP = PallasSpendAuth;
type PallasS = <PallasSpendAuth as CurvePoint>::Scalar;

/// Live `t-of-n` Zcash Orchard (`pZEC`) validator custody committee over `Pallas` `SpendAuthPoint`.
pub struct ZcashFrostCommittee {
    pub epoch: u64,
    pub threshold: u32,
    pub num_validators: u32,
    pub group_key: PallasP,
    shares: BTreeMap<u32, PallasS>,
}

fn redpallas_challenge(r: &PallasP, pk: &PallasP, msg: &[u8]) -> PallasS {
    let mut h = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(b"Zcash_RedPallasH")
        .to_state();
    h.update(r.compress().as_ref());
    h.update(pk.compress().as_ref());
    h.update(msg);
    let out = h.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(out.as_bytes());
    PallasS::from_bytes_wide(&wide)
}

impl ZcashFrostCommittee {
    /// Run a full hardened `frostito` Feldman VSS DKG (with Komlo-Goldberg PoK verification)
    /// for `t-of-n` validators (e.g., `5-of-7` at launch).
    pub fn run_dkg(epoch: u64, threshold: u32, num_validators: u32) -> Result<Self, CustodyError> {
        let mut rng = OsRng;
        let mut state = DkgState::<PallasP>::new(epoch, threshold, num_validators);
        let mut dealers = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for i in 1..=num_validators {
            let dealer =
                DkgDealer::<PallasP>::new(i, threshold, &mut rng).map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            let r1 = dealer.round1_package(epoch, &mut rng);
            state
                .submit_commitment(r1)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            commitments.insert(i, dealer.commitment().clone());
            dealers.insert(i, dealer);
        }

        let group_key = state
            .derive_group_key()
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
        let mut shares = BTreeMap::new();
        for j in 1..=num_validators {
            let mut agg = DkgAggregator::<PallasP>::all_dealers(j, num_validators)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            for i in 1..=num_validators {
                let sub = dealers[&i]
                    .generate_subshare(j)
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                agg.add_subshare(sub, &commitments[&i])
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            }
            let s = agg
                .finalize()
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            shares.insert(j, s);
        }

        Ok(Self {
            epoch,
            threshold,
            num_validators,
            group_key,
            shares,
        })
    }

    /// Dealerless key-preserving reshare via `frostito::reshare` (e.g., `5-of-7 -> 6-of-11`)
    /// keeping the EXACT same Orchard escrow group public key!
    pub fn reshare(&self, new_epoch: u64, new_t: u32, new_n: u32) -> Result<Self, CustodyError> {
        let mut rng = OsRng;
        let dealer_set: Vec<u32> = (1..=self.threshold).collect();
        let mut dealers = BTreeMap::new();
        for &i in &dealer_set {
            let d = ReshareDealer::<PallasP>::new(i, self.shares[&i].clone(), new_t, &mut rng)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            dealers.insert(i, d);
        }

        let mut new_shares = BTreeMap::new();
        for j in 1..=new_n {
            let mut agg = ReshareAggregator::<PallasP>::new(j, &dealer_set)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            for (&_i, dealer) in &dealers {
                let sub = dealer
                    .generate_subshare(j)
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                let ok = agg
                    .add_subshare(sub, dealer.commitment().clone())
                    .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
                if !ok {
                    return Err(CustodyError::Frostito("invalid reshare subshare".into()));
                }
            }
            let (share, _poly) = agg
                .finalize(&self.group_key)
                .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
            new_shares.insert(j, share);
        }

        // Verify reconstructed group key matches invariant
        let subset: Vec<u32> = (1..=new_t).collect();
        let lambdas = compute_lagrange_coefficients::<PallasS>(&subset)
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;
        let mut check_pk = PallasP::identity();
        for (&idx, lam) in subset.iter().zip(lambdas.iter()) {
            let term = PallasP::generator().mul_scalar(&new_shares[&idx].mul(lam));
            check_pk = check_pk.add(&term);
        }
        if check_pk != self.group_key {
            return Err(CustodyError::GroupKeyMismatch);
        }

        Ok(Self {
            epoch: new_epoch,
            threshold: new_t,
            num_validators: new_n,
            group_key: self.group_key.clone(),
            shares: new_shares,
        })
    }

    pub fn group_key_bytes(&self) -> Vec<u8> {
        self.group_key.compress().as_ref().to_vec()
    }

    /// Execute a `t-of-n` threshold RedPallas SpendAuth Schnorr signing round and verify `s·G == R + c·Y`.
    pub fn sign_withdrawal(&self, signers: &[u32], sighash: &[u8]) -> Result<FrostCustodySignature, CustodyError> {
        if signers.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: signers.len(),
            });
        }
        let active = &signers[..self.threshold as usize];
        let mut rng = OsRng;
        let lambdas = compute_lagrange_coefficients::<PallasS>(active)
            .map_err(|e| CustodyError::Frostito(format!("{e:?}")))?;

        // Round 1: per-signer nonces & commitments
        let mut nonces = Vec::with_capacity(active.len());
        let mut r_agg = PallasP::identity();
        for _ in active {
            let k = PallasS::random(&mut rng);
            let r_i = PallasP::generator().mul_scalar(&k);
            r_agg = r_agg.add(&r_i);
            nonces.push(k);
        }

        // Round 2: RedPallas challenge & partial signature shares
        let c = redpallas_challenge(&r_agg, &self.group_key, sighash);
        let mut s_agg = PallasS::zero();
        for ((&idx, lam), k_i) in active.iter().zip(lambdas.iter()).zip(nonces.iter()) {
            let x_i = &self.shares[&idx];
            // s_i = k_i + c * lambda_i * x_i
            let s_i = k_i.add(&c.mul(&lam.mul(x_i)));
            s_agg = s_agg.add(&s_i);
        }

        // Independent Schnorr verification: s·G == R + c·Y
        let lhs = PallasP::generator().mul_scalar(&s_agg);
        let rhs = r_agg.add(&self.group_key.mul_scalar(&c));
        let verified = lhs == rhs;
        if !verified {
            return Err(CustodyError::InvalidSignature);
        }

        let mut sig_bytes = Vec::with_capacity(64);
        sig_bytes.extend_from_slice(r_agg.compress().as_ref());
        sig_bytes.extend_from_slice(&s_agg.to_bytes());

        Ok(FrostCustodySignature {
            chain: CustodyChain::ZcashOrchard,
            epoch: self.epoch,
            threshold: self.threshold,
            num_validators: self.num_validators,
            signers: active.to_vec(),
            group_key_bytes: self.group_key_bytes(),
            signature_bytes: sig_bytes,
            verified,
        })
    }
}

// ============================================================================
// 2. Bitcoin Taproot (pBTC) — Real ZF frost-secp256k1-tr BIP-340 FROST!
// ============================================================================

/// Live `t-of-n` Bitcoin Taproot (`pBTC`) validator custody committee using ZF `frost-secp256k1-tr` (RFC 9591 + BIP-340).
pub struct BitcoinTaprootCommittee {
    pub epoch: u64,
    pub threshold: u32,
    pub num_validators: u32,
    pub pubkeys: frost_secp256k1_tr::keys::PublicKeyPackage,
    key_packages: BTreeMap<u32, frost_secp256k1_tr::keys::KeyPackage>,
}

impl BitcoinTaprootCommittee {
    /// Run a full RFC 9591 distributed key generation (part1 -> part2 -> part3) over `secp256k1-tr`!
    pub fn run_dkg(epoch: u64, threshold: u32, num_validators: u32) -> Result<Self, CustodyError> {
        use frost_secp256k1_tr as tr;
        let mut rng = OsRng;
        let mut r1_secrets = BTreeMap::new();
        let mut r1_packages = BTreeMap::new();

        for i in 1..=num_validators {
            let id = tr::Identifier::try_from(i as u16)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            let (sec, pkg) = tr::keys::dkg::part1(id, num_validators as u16, threshold as u16, &mut rng)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            r1_secrets.insert(id, sec);
            r1_packages.insert(id, pkg);
        }

        let mut r2_secrets = BTreeMap::new();
        let mut r2_received: BTreeMap<tr::Identifier, BTreeMap<tr::Identifier, tr::keys::dkg::round2::Package>> =
            BTreeMap::new();

        for (&id, sec) in &r1_secrets {
            let mut others = r1_packages.clone();
            others.remove(&id);
            let (r2_sec, r2_pkgs) = tr::keys::dkg::part2(sec.clone(), &others)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            r2_secrets.insert(id, r2_sec);
            for (recip, pkg) in r2_pkgs {
                r2_received.entry(recip).or_default().insert(id, pkg);
            }
        }

        let mut key_packages = BTreeMap::new();
        let mut pubkeys_opt = None;
        for i in 1..=num_validators {
            let id = tr::Identifier::try_from(i as u16)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            let mut r1_others = r1_packages.clone();
            r1_others.remove(&id);
            let (kp, pkp) = tr::keys::dkg::part3(&r2_secrets[&id], &r1_others, &r2_received[&id])
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            key_packages.insert(i, kp);
            pubkeys_opt = Some(pkp);
        }

        Ok(Self {
            epoch,
            threshold,
            num_validators,
            pubkeys: pubkeys_opt.unwrap(),
            key_packages,
        })
    }

    pub fn group_key_bytes(&self) -> Vec<u8> {
        self.pubkeys
            .verifying_key()
            .serialize()
            .unwrap_or_default()
    }

    /// Execute an RFC 9591 + BIP-340 Taproot FROST signing round (`round1 -> round2 -> aggregate -> verify`).
    pub fn sign_withdrawal(&self, signers: &[u32], sighash: &[u8]) -> Result<FrostCustodySignature, CustodyError> {
        use frost_secp256k1_tr as tr;
        if signers.len() < self.threshold as usize {
            return Err(CustodyError::InsufficientSigners {
                needed: self.threshold as usize,
                got: signers.len(),
            });
        }
        let active = &signers[..self.threshold as usize];
        let mut rng = OsRng;
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for &idx in active {
            let kp = &self.key_packages[&idx];
            let id = *kp.identifier();
            let (n, c) = tr::round1::commit(kp.signing_share(), &mut rng);
            nonces.insert(id, n);
            commitments.insert(id, c);
        }

        let signing_package = tr::SigningPackage::new(commitments, sighash);
        let mut sig_shares = BTreeMap::new();
        for &idx in active {
            let kp = &self.key_packages[&idx];
            let id = *kp.identifier();
            let share = tr::round2::sign(&signing_package, &nonces[&id], kp)
                .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
            sig_shares.insert(id, share);
        }

        let group_sig = tr::aggregate(&signing_package, &sig_shares, &self.pubkeys)
            .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;
        self.pubkeys
            .verifying_key()
            .verify(sighash, &group_sig)
            .map_err(|_| CustodyError::InvalidSignature)?;

        let sig_bytes = group_sig
            .serialize()
            .map_err(|e| CustodyError::ZfFrost(format!("{e:?}")))?;

        Ok(FrostCustodySignature {
            chain: CustodyChain::BitcoinTaproot,
            epoch: self.epoch,
            threshold: self.threshold,
            num_validators: self.num_validators,
            signers: active.to_vec(),
            group_key_bytes: self.group_key_bytes(),
            signature_bytes: sig_bytes,
            verified: true,
        })
    }
}
