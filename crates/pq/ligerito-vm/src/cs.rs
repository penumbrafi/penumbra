//! Sparse R1CS constraint system over `GF(2^128)` with explicit 2-phase witness allocation.
//!
//! - Variable `0` is ALWAYS the constant `1`.
//! - Phase 1 variables (`1..=phase1_end`): execution trace, bit columns, ALU, ROM decode, memory ops.
//! - Phase 2 variables (`phase1_end+1..num_vars`): offline memory checking grand-product accumulators
//!   computed strictly AFTER committing `w_1` (`cm_1`) and drawing Fiat-Shamir challenges `(α, β, γ)`.

use ligerito_binary_fields::{BinaryElem128 as F, BinaryFieldElement};

pub type Var = usize;
pub const ONE: Var = 0;

#[inline]
pub fn fe(v: u128) -> F {
    F::from(v)
}

#[inline]
pub fn val(x: F) -> u128 {
    x.poly().value()
}

/// Linear combination `Σ_i coeff_i * z[var_i]` over `GF(2^128)`.
#[derive(Clone, Debug, Default)]
pub struct Lin(pub Vec<(Var, F)>);

impl Lin {
    pub fn zero() -> Self {
        Self(Vec::new())
    }

    pub fn constant(c: F) -> Self {
        if c == F::zero() {
            Self::zero()
        } else {
            Self(vec![(ONE, c)])
        }
    }

    pub fn var(v: Var) -> Self {
        Self(vec![(v, F::one())])
    }

    pub fn scaled(v: Var, c: F) -> Self {
        if c == F::zero() {
            Self::zero()
        } else {
            Self(vec![(v, c)])
        }
    }

    pub fn add(mut self, other: &Lin) -> Self {
        self.0.extend_from_slice(&other.0);
        self
    }

    pub fn add_var(mut self, v: Var) -> Self {
        self.0.push((v, F::one()));
        self
    }

    pub fn add_scaled(mut self, v: Var, c: F) -> Self {
        if c != F::zero() {
            self.0.push((v, c));
        }
        self
    }

    pub fn add_const(mut self, c: F) -> Self {
        if c != F::zero() {
            self.0.push((ONE, c));
        }
        self
    }

    pub fn scale(mut self, c: F) -> Self {
        if c == F::zero() {
            self.0.clear();
        } else {
            for (_, coeff) in &mut self.0 {
                *coeff = coeff.mul(&c);
            }
        }
        self
    }

    pub fn eval(&self, z: &[F]) -> F {
        let mut acc = F::zero();
        for &(v, c) in &self.0 {
            acc = acc.add(&c.mul(&z[v]));
        }
        acc
    }
}

#[derive(Clone, Debug)]
pub struct Constraint {
    pub a: Lin,
    pub b: Lin,
    pub c: Lin,
}

/// Two-phase sparse R1CS constraint system over `GF(2^128)`.
#[derive(Clone, Debug)]
pub struct Cs {
    /// Full assignment vector `z`: `z[0] = 1`, `z[1..=phase1_vars]` = `w_1`, rest = `w_2`.
    pub values: Vec<F>,
    pub constraints: Vec<Constraint>,
    /// Number of Phase 1 witness variables (excluding constant `ONE = 0`).
    pub phase1_vars: usize,
    pub in_phase2: bool,
    /// When false (verifier synthesis), witness values are dummy zeros.
    pub witness_present: bool,
}

impl Cs {
    pub fn new(witness_present: bool) -> Self {
        Self {
            values: vec![F::one()],
            constraints: Vec::new(),
            phase1_vars: 0,
            in_phase2: false,
            witness_present,
        }
    }

    pub fn num_vars(&self) -> usize {
        self.values.len()
    }

    pub fn phase2_vars(&self) -> usize {
        self.values.len() - 1 - self.phase1_vars
    }

    pub fn enter_phase2(&mut self) {
        assert!(!self.in_phase2, "already in phase 2");
        self.phase1_vars = self.values.len() - 1;
        self.in_phase2 = true;
    }

    #[inline]
    pub fn alloc(&mut self, value: F) -> Var {
        let v = self.values.len();
        self.values
            .push(if self.witness_present { value } else { F::zero() });
        v
    }

    /// Allocate a boolean witness variable and constrain `b * (b + 1) = 0`.
    #[inline]
    pub fn alloc_bit(&mut self, b: bool) -> Var {
        let v = self.alloc(if b { F::one() } else { F::zero() });
        self.constrain(Lin::var(v), Lin::var(v).add_const(F::one()), Lin::zero());
        v
    }

    /// Allocate `32` boolean variables representing `val` LSB-first (`bit i` at `out[i]`).
    pub fn alloc_u32_bits(&mut self, value: u32) -> [Var; 32] {
        let mut out = [0usize; 32];
        for i in 0..32 {
            out[i] = self.alloc_bit(((value >> i) & 1) == 1);
        }
        out
    }

    /// Pack an array of bit variables LSB-first into a single `GF(2^128)` linear combination:
    /// `Σ_{i} bits[i] * x^i`.
    pub fn pack_bits(&self, bits: &[Var]) -> Lin {
        let mut lin = Lin::zero();
        for (i, &b) in bits.iter().enumerate() {
            debug_assert!(i < 128);
            lin.0.push((b, F::from(1u128 << i)));
        }
        lin
    }

    /// Allocate a packed field element equal to `pack_bits(bits)` (useful when a value
    /// feeds many constraints to keep constraint rows sparse).
    pub fn alloc_packed_bits(&mut self, bits: &[Var]) -> Var {
        let packed = self.pack_bits(bits);
        let v = self.alloc(packed.eval(&self.values));
        self.enforce_eq(Lin::var(v), packed);
        v
    }

    #[inline]
    pub fn constrain(&mut self, a: Lin, b: Lin, c: Lin) {
        self.constraints.push(Constraint { a, b, c });
    }

    #[inline]
    pub fn enforce_zero(&mut self, x: Lin) {
        self.constrain(x, Lin::constant(F::one()), Lin::zero());
    }

    #[inline]
    pub fn enforce_eq(&mut self, x: Lin, y: Lin) {
        // In characteristic 2, x == y iff x + y == 0.
        self.enforce_zero(x.add(&y));
    }

    /// Allocate `c = a * b` and constrain `a * b = c`.
    pub fn mul(&mut self, a: Lin, b: Lin) -> Var {
        let v = if self.witness_present {
            a.eval(&self.values).mul(&b.eval(&self.values))
        } else {
            F::zero()
        };
        let out = self.alloc(v);
        self.constrain(a, b, Lin::var(out));
        out
    }

    /// Multiplexer: `out = sel ? if_one : if_zero = if_zero + sel * (if_one + if_zero)`.
    pub fn select(&mut self, sel: Var, if_one: Lin, if_zero: Lin) -> Var {
        let diff = if_one.add(&if_zero);
        let prod = if self.witness_present {
            self.values[sel].mul(&diff.eval(&self.values))
        } else {
            F::zero()
        };
        let out_val = if self.witness_present {
            if_zero.eval(&self.values).add(&prod)
        } else {
            F::zero()
        };
        let out = self.alloc(out_val);
        // sel * (if_one + if_zero) = out + if_zero
        self.constrain(Lin::var(sel), diff, Lin::var(out).add(&if_zero));
        out
    }

    /// Enforce `(a == b)` when `sel == 1`: `sel * (a + b) = 0`.
    pub fn enforce_eq_if(&mut self, sel: Lin, a: Lin, b: Lin) {
        self.constrain(sel, a.add(&b), Lin::zero());
    }

    /// Enforce that a slice of boolean variables (`alloc_bit` already applied to each) is strictly
    /// one-hot (exact Hamming weight 1). Over characteristic-2 `GF(2^128)`, checking `Σ b_i = 1`
    /// alone only enforces odd parity, allowing multi-bit XOR forgery for `len >= 3`.
    pub fn enforce_one_hot(&mut self, bits: &[Var]) {
        if bits.is_empty() {
            self.enforce_eq(Lin::zero(), Lin::constant(F::one()));
            return;
        }
        if bits.len() <= 2 {
            let sum = bits
                .iter()
                .fold(Lin::zero(), |acc, &v| acc.add_var(v));
            self.enforce_eq(sum, Lin::constant(F::one()));
            return;
        }
        let mut prefix = Lin::var(bits[0]);
        for &b in &bits[1..] {
            self.constrain(prefix.clone(), Lin::var(b), Lin::zero());
            prefix = prefix.add_var(b);
        }
        self.enforce_eq(prefix, Lin::constant(F::one()));
    }

    /// Check that all constraints are satisfied by `self.values`.
    pub fn check_satisfied(&self) -> Result<(), usize> {
        for (i, c) in self.constraints.iter().enumerate() {
            let av = c.a.eval(&self.values);
            let bv = c.b.eval(&self.values);
            let cv = c.c.eval(&self.values);
            if av.mul(&bv) != cv {
                return Err(i);
            }
        }
        Ok(())
    }

    /// Soundness audit: verify every witness variable `1..num_vars` appears in >= 1 constraint.
    pub fn no_unconstrained_witness_variables(&self) -> bool {
        let mut used = vec![false; self.values.len()];
        used[0] = true;
        for c in &self.constraints {
            for &(v, _) in c.a.0.iter().chain(&c.b.0).chain(&c.c.0) {
                if v < used.len() {
                    used[v] = true;
                }
            }
        }
        used.iter().all(|&u| u)
    }

    /// Deterministic SHA-256 digest of the constraint system shape (variable counts,
    /// row indices, variable indices, and coefficients).
    pub fn shape_digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"ligerito-vm-cs-shape-v2");
        h.update((self.phase1_vars as u64).to_le_bytes());
        h.update((self.values.len() as u64).to_le_bytes());
        h.update((self.constraints.len() as u64).to_le_bytes());
        for c in &self.constraints {
            for lc in [&c.a, &c.b, &c.c] {
                h.update((lc.0.len() as u32).to_le_bytes());
                for &(v, coeff) in &lc.0 {
                    h.update((v as u64).to_le_bytes());
                    h.update(val(coeff).to_le_bytes());
                }
            }
        }
        h.finalize().into()
    }

    /// Zeroize all secret witness values in memory.
    pub fn zeroize(&mut self) {
        for x in &mut self.values {
            unsafe { core::ptr::write_volatile(x, F::zero()) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for Cs {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_digest_binds_var_indices_and_coeffs() {
        let mut a = Cs::new(true);
        let x1 = a.alloc(fe(7));
        let x2 = a.alloc(fe(9));
        a.constrain(Lin::scaled(x1, fe(3)), Lin::var(x2), Lin::zero());

        let mut b = Cs::new(true);
        let y1 = b.alloc(fe(7));
        let y2 = b.alloc(fe(9));
        b.constrain(Lin::scaled(y2, fe(3)), Lin::var(y1), Lin::zero());

        let mut c = Cs::new(true);
        let z1 = c.alloc(fe(7));
        let z2 = c.alloc(fe(9));
        c.constrain(Lin::scaled(z1, fe(5)), Lin::var(z2), Lin::zero());

        assert_ne!(a.shape_digest(), b.shape_digest());
        assert_ne!(a.shape_digest(), c.shape_digest());
        assert_ne!(b.shape_digest(), c.shape_digest());
    }

    #[test]
    fn zeroize_clears_witness_values() {
        let mut cs = Cs::new(true);
        let v = cs.alloc(fe(0xDEAD_BEEF));
        assert_eq!(cs.values[v], fe(0xDEAD_BEEF));
        cs.zeroize();
        assert!(cs.values.iter().all(|&x| x == F::zero()));
    }
}
