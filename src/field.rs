//! Fixed-width arithmetic for the two SGG4 prime fields.
//! All core loops and indexing depend only on public geometry.
//! This is not a compiler/hardware constant-time certification.
use crate::Error;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    F255,
    F521,
}

impl Kind {
    pub(crate) fn bytes(self) -> usize {
        match self {
            Self::F255 => 32,
            Self::F521 => 66,
        }
    }

    pub(crate) fn is_canonical(self, bytes: &[u8]) -> bool {
        if bytes.len() != self.bytes() {
            return false;
        }
        match self {
            Self::F255 => Elem::<4>::decode(bytes).1,
            Self::F521 => Elem::<9>::decode(bytes).1,
        }
    }
}

// Little-endian limbs, only N=4 or N=9 instantiated.
// Owned elements and array scratch are zeroized on drop.
struct Elem<const N: usize>(Zeroizing<[u64; N]>);

impl<const N: usize> Elem<N> {
    const SHIFT: u32 = if N == 4 { 63 } else { 9 };
    const C: u64 = if N == 4 { 19 } else { 1 };
    const MASK: u64 = (1u64 << Self::SHIFT) - 1;
    const ENCODED: usize = if N == 4 { 32 } else { 66 };
    const CHUNK: usize = if N == 4 { 31 } else { 64 };

    fn zero() -> Self {
        Self(Zeroizing::new([0; N]))
    }

    fn modulus() -> [u64; N] {
        let mut p = [u64::MAX; N];
        p[0] = 0u64.wrapping_sub(Self::C);
        p[N - 1] = Self::MASK;
        p
    }

    // Subtract a public modulus; final borrow is 1 iff x < p.
    fn subtract_modulus(&self) -> (Self, u64) {
        let mut d = Self::zero();
        let p = Self::modulus();
        let mut borrow = 0;
        for (i, &pi) in p.iter().enumerate() {
            let (v, b1) = self.0[i].overflowing_sub(pi);
            let (v, b2) = v.overflowing_sub(borrow);
            d.0[i] = v;
            borrow = u64::from(b1 | b2);
        }
        (d, borrow)
    }

    fn decode(bytes: &[u8]) -> (Self, bool) {
        debug_assert_eq!(bytes.len(), Self::ENCODED);
        let mut x = Self::zero();
        for (i, &b) in bytes.iter().rev().enumerate() {
            x.0[i / 8] |= u64::from(b) << ((i % 8) * 8);
        }
        let (_, borrow) = x.subtract_modulus();
        (x, borrow == 1)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![0; Self::ENCODED];
        for (i, b) in out.iter_mut().rev().enumerate() {
            *b = (self.0[i / 8] >> ((i % 8) * 8)) as u8;
        }
        out
    }

    // For inputs bounded by p^2, high = x >> k fits N limbs.
    // Replace x by (x mod 2^k) + c*(x >> k), p=2^k-c.
    // Fixed 18-limb backing even for the 255-bit field.
    fn fold(x: &[u64; 18]) -> Zeroizing<[u64; 18]> {
        let mut out = Zeroizing::new([0; 18]);
        let mut carry = 0u128;
        for i in 0..N {
            let hi = (x[N - 1 + i] >> Self::SHIFT) | (x[N + i] << (64 - Self::SHIFT));
            let lo = if i == N - 1 {
                x[i] & Self::MASK
            } else {
                x[i]
            };
            let v = u128::from(lo) + u128::from(hi) * u128::from(Self::C) + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
        out[N] = carry as u64;
        out
    }

    fn reduce(x: &[u64; 18]) -> Self {
        // First fold < (c+1)*2^k; second fold < 2^k+c^2.
        // For c=1 or 19 this is < 2p and fits N limbs.
        let first = Self::fold(x);
        let second = Self::fold(&first);
        let mut v = Self::zero();
        v.0.copy_from_slice(&second[..N]);
        let (d, borrow) = v.subtract_modulus();
        // Select d iff v >= p, without a secret-dependent branch.
        let mask = 0u64.wrapping_sub(1 ^ borrow);
        for i in 0..N {
            v.0[i] = (d.0[i] & mask) | (v.0[i] & !mask);
        }
        v
    }

    fn add(&self, rhs: &Self) -> Self {
        let mut x = Zeroizing::new([0u64; 18]);
        let mut carry = 0u128;
        for (i, word) in x.iter_mut().take(N).enumerate() {
            let v = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            *word = v as u64;
            carry = v >> 64;
        }
        x[N] = carry as u64;
        Self::reduce(&x)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let mut x = Zeroizing::new([0u64; 18]);
        for i in 0..N {
            let mut carry = 0u128;
            for j in 0..N {
                // Maximum is (2^64-1)^2 + 2*(2^64-1) = 2^128-1.
                let v = u128::from(self.0[i]) * u128::from(rhs.0[j])
                    + u128::from(x[i + j])
                    + carry;
                x[i + j] = v as u64;
                carry = v >> 64;
            }
            x[i + N] = carry as u64;
        }
        Self::reduce(&x)
    }
}

pub(crate) struct Poly<const N: usize> {
    a: Elem<N>,
    z: Elem<N>,
    v: Elem<N>,
}

impl<const N: usize> Poly<N> {
    fn new(a: &[u8], z: &[u8]) -> Result<Self, Error> {
        if a.len() != Elem::<N>::ENCODED || z.len() != Elem::<N>::ENCODED {
            return Err(Error::Format);
        }
        let (a, va) = Elem::<N>::decode(a);
        let (z, vz) = Elem::<N>::decode(z);
        if !(va & vz) {
            return Err(Error::Format);
        }
        Ok(Self {
            a,
            z,
            v: Elem::zero(),
        })
    }

    fn update(&mut self, data: &[u8]) {
        let w = Elem::<N>::CHUNK;
        let t = Elem::<N>::ENCODED;
        for chunk in data.chunks(w) {
            let mut b = Zeroizing::new([0u8; 66]);
            // Right-zero-pad each chunk, with leading zeros for field encoding.
            b[t - w..t - w + chunk.len()].copy_from_slice(chunk);
            let (x, _) = Elem::<N>::decode(&b[..t]);
            self.v = self.v.add(&x).mul(&self.a);
        }
    }

    fn finish(self) -> Vec<u8> {
        self.v.add(&self.z).encode()
    }
}

pub(crate) enum Polynomial {
    F255(Poly<4>),
    F521(Poly<9>),
}

impl Polynomial {
    pub(crate) fn new(kind: Kind, a: &[u8], z: &[u8]) -> Result<Self, Error> {
        match kind {
            Kind::F255 => Ok(Self::F255(Poly::new(a, z)?)),
            Kind::F521 => Ok(Self::F521(Poly::new(a, z)?)),
        }
    }

    /// One right-zero-padded component. Caller controls component boundaries.
    pub(crate) fn update(&mut self, data: &[u8]) {
        match self {
            Self::F255(p) => p.update(data),
            Self::F521(p) => p.update(data),
        }
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        match self {
            Self::F255(p) => p.finish(),
            Self::F521(p) => p.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    fn encode(n: &BigUint, t: usize) -> Vec<u8> {
        let b = n.to_bytes_be();
        let mut out = vec![0; t];
        out[t - b.len()..].copy_from_slice(&b);
        out
    }

    // Deterministic PUBLIC test generator, not a cryptographic RNG.
    fn next(state: &mut u64) -> u8 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state as u8
    }

    fn compare<const N: usize>(kind: Kind, p: BigUint) {
        let t = kind.bytes();
        let mut rng = 0x7d35_9ef4_1752_9c83;
        let edge = [
            BigUint::from(0u8),
            BigUint::from(1u8),
            &p - 1u8,
            &p - 2u8,
            &p / 2u8,
        ];
        let arithmetic = |a: &BigUint, b: &BigUint| {
            let (x, va) = Elem::<N>::decode(&encode(a, t));
            let (y, vb) = Elem::<N>::decode(&encode(b, t));
            assert!(va && vb);
            assert_eq!(BigUint::from_bytes_be(&x.add(&y).encode()), (a + b) % &p);
            assert_eq!(BigUint::from_bytes_be(&x.mul(&y).encode()), (a * b) % &p);
        };
        for a in &edge {
            for b in &edge {
                arithmetic(a, b);
            }
        }
        for _ in 0..2048 {
            let a = BigUint::from_bytes_be(&(0..t).map(|_| next(&mut rng)).collect::<Vec<_>>()) % &p;
            let b = BigUint::from_bytes_be(&(0..t).map(|_| next(&mut rng)).collect::<Vec<_>>()) % &p;
            arithmetic(&a, &b);
        }
        assert!(!kind.is_canonical(&encode(&p, t)));
        assert!(!kind.is_canonical(&encode(&(&p + 1u8), t)));
        assert!(!kind.is_canonical(&vec![255; t]));
        assert!(kind.is_canonical(&encode(&(&p - 1u8), t)));
        assert!(!kind.is_canonical(&vec![0; t - 1]));
        assert!(Polynomial::new(kind, &encode(&p, t), &vec![0; t]).is_err());
        assert!(Polynomial::new(kind, &vec![0; t], &encode(&p, t)).is_err());

        // Test the separate-component padding used by share authentication,
        // with zero, one, p-1 and random coefficients and masks.
        let w = Elem::<N>::CHUNK;
        for a in &edge {
            for z in &edge {
                let mut poly = Polynomial::new(kind, &encode(a, t), &encode(z, t)).unwrap();
                let mut v = BigUint::from(0u8);
                for len in [0, 1, w - 1, w, w + 1, 2 * w + 3, 4096] {
                    let data: Vec<_> = (0..len).map(|_| next(&mut rng)).collect();
                    poly.update(&data);
                    for chunk in data.chunks(w) {
                        let mut b = chunk.to_vec();
                        b.resize(w, 0);
                        v = ((v + BigUint::from_bytes_be(&b)) * a) % &p;
                    }
                }
                assert_eq!(poly.finish(), encode(&((v + z) % &p), t));
            }
        }
    }

    #[test]
    fn field255_against_biguint() {
        compare::<4>(Kind::F255, (BigUint::from(1u8) << 255usize) - 19u8);
    }

    #[test]
    fn field521_against_biguint() {
        compare::<9>(Kind::F521, (BigUint::from(1u8) << 521usize) - 1u8);
    }
}
