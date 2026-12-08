//! Trusted-dealer Shamir sharing of ABSOLUTE key envelopes.
//! Shares are confidential but unauthenticated. No distributed OTP ledger.
use crate::{
    container::{absent, eof, exact, invalid, key_header, parent, prefix, regular, rng, staged},
    Header,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[path = "share_auth.rs"]
pub mod auth;

const MAGIC: &[u8; 8] = b"SGG4SHR1";
const HEADER_BYTES: usize = 112;
const MAX_SHARES: usize = 16;

// GF(2^8), modulus x^8+x^4+x^3+x+1. Fixed iteration count.
// No machine-level constant-time or secure erasure claim.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    for _ in 0..8 {
        out ^= a & 0u8.wrapping_sub(b & 1);
        let high = a >> 7;
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(high));
        b >>= 1;
    }
    out
}

fn inv(a: u8) -> u8 {
    // All callers establish a != 0 using public distinct indices.
    let mut r = 1;
    for _ in 0..254 {
        r = mul(r, a);
    }
    r
}

fn evaluate(secret: u8, coeff: &[u8], x: u8) -> u8 {
    let mut y = 0;
    for &a in coeff.iter().rev() {
        y = mul(y, x) ^ a;
    }
    mul(y, x) ^ secret
}

fn weights(xs: &[u8]) -> Vec<u8> {
    xs.iter()
        .map(|&x| {
            let mut num = 1;
            let mut den = 1;
            for &y in xs {
                if x != y {
                    num = mul(num, y);
                    den = mul(den, x ^ y);
                }
            }
            mul(num, inv(den))
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShareSet {
    header: Header,
    id: [u8; 32],
    threshold: u8,
    count: u8,
    demo: bool,
}

impl ShareSet {
    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn threshold(&self) -> u8 {
        self.threshold
    }
    pub fn count(&self) -> u8 {
        self.count
    }
    pub fn demo(&self) -> bool {
        self.demo
    }
    fn body_bytes(&self) -> u64 {
        self.header.envelope_bytes() - 72
    }
    fn encode(&self, x: u8) -> [u8; HEADER_BYTES] {
        let mut p = [0; HEADER_BYTES];
        p[..8].copy_from_slice(MAGIC);
        p[8..72].copy_from_slice(self.header.bytes());
        p[72..104].copy_from_slice(&self.id);
        p[104] = self.threshold;
        p[105] = self.count;
        p[106] = x;
        p[107] = u8::from(self.demo);
        p
    }
    fn read(f: &mut File) -> io::Result<(Self, u8)> {
        let p = exact(f, HEADER_BYTES)?;
        if &p[..8] != MAGIC || p[108..] != [0; 4] || p[107] > 1 {
            return Err(invalid());
        }
        let header = Header::parse(&p[8..72]).map_err(|_| invalid())?;
        let (threshold, count, x) = (p[104], p[105], p[106]);
        if header.suite().static_key_bytes().is_some()
            || threshold < 2
            || threshold > count
            || usize::from(count) > MAX_SHARES
            || x == 0
            || x > count
        {
            return Err(invalid());
        }
        let set = Self {
            header,
            id: p[72..104].try_into().map_err(|_| invalid())?,
            threshold,
            count,
            demo: p[107] == 1,
        };
        if f.metadata()?.len() != HEADER_BYTES as u64 + set.body_bytes() {
            return Err(invalid());
        }
        Ok((set, x))
    }
}

fn validate_record(h: &Header, key: &[u8]) -> io::Result<()> {
    let kind = h.suite().field().ok_or_else(invalid)?;
    let t = kind.bytes();
    if key.len() != h.record_key_bytes() {
        return Err(invalid());
    }
    let valid = kind.is_canonical(&key[h.block()..h.block() + t])
        & kind.is_canonical(&key[h.block() + t..]);
    if !valid {
        return Err(invalid());
    }
    Ok(())
}

/// Split an existing ABSOLUTE key envelope. The dealer and original key must
/// be trusted. External entropy must be independent uniform secret bytes,
/// fresh for every split. None selects an explicitly computational demo.
/// Each output is individually no-clobber; a multi-file failure may leave a
/// partial set. Do not retry with reused entropy. The original key is retained.
pub fn split(
    key: &Path,
    destinations: &[PathBuf],
    threshold: u8,
    entropy: Option<&Path>,
) -> io::Result<ShareSet> {
    let count = destinations.len();
    if threshold < 2 || usize::from(threshold) > count || count > MAX_SHARES {
        return Err(invalid());
    }
    for (i, path) in destinations.iter().enumerate() {
        absent(path)?;
        if destinations[..i].contains(path) {
            return Err(invalid());
        }
    }
    let mut source = regular(key, true)?;
    let header = key_header(&mut source)?;
    if header.suite().static_key_bytes().is_some() {
        return Err(invalid());
    }
    let mut id = [0; 32];
    rng(&mut id)?;
    let mut random = entropy.map(|p| regular(p, true)).transpose()?;
    let set = ShareSet {
        header,
        id,
        threshold,
        count: count as u8,
        demo: random.is_none(),
    };
    let degree = usize::from(threshold - 1);
    let needed = set
        .body_bytes()
        .checked_mul(degree as u64)
        .ok_or_else(invalid)?;
    if let Some(ref f) = random {
        if f.metadata()?.len() != needed {
            return Err(invalid());
        }
    }
    let mut outputs = Vec::with_capacity(count);
    for (i, path) in destinations.iter().enumerate() {
        let mut f = NamedTempFile::new_in(parent(path))?;
        f.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(&set.encode((i + 1) as u8))?;
        outputs.push(f);
    }
    // Process a record at a time; coefficient and share scratch stays bounded.
    for _ in 0..=set.header.blocks() {
        let secret = exact(&mut source, set.header.record_key_bytes())?;
        validate_record(&set.header, &secret)?;
        for chunk in secret.chunks(16384) {
            let mut coeff = Zeroizing::new(vec![0; chunk.len() * degree]);
            match random.as_mut() {
                Some(f) => f.read_exact(&mut coeff)?,
                None => rng(&mut coeff)?,
            }
            let mut share = Zeroizing::new(vec![0; chunk.len()]);
            for (i, f) in outputs.iter_mut().enumerate() {
                for (j, (&s, a)) in chunk.iter().zip(coeff.chunks_exact(degree)).enumerate() {
                    share[j] = evaluate(s, a, (i + 1) as u8);
                }
                f.write_all(&share)?;
            }
        }
    }
    eof(&mut source)?;
    if let Some(ref mut f) = random {
        eof(f)?;
    }
    for f in &outputs {
        f.as_file().sync_all()?;
    }
    for (f, path) in outputs.into_iter().zip(destinations) {
        let published = f.persist_noclobber(path).map_err(|e| e.error)?;
        published.sync_all()?;
        File::open(parent(path))?.sync_all()?;
    }
    Ok(set)
}

/// Recover from exactly threshold distinct TRUSTED shares. Structural and
/// canonical-field checks are not authenticity checks. Never combine untrusted
/// shares; even valid ABSOLUTE tags do not bind the reconstructed OTP pad.
pub fn recover_trusted(shares: &[PathBuf], output: &Path) -> io::Result<ShareSet> {
    absent(output)?;
    if !(2..=MAX_SHARES).contains(&shares.len()) {
        return Err(invalid());
    }
    let mut inputs = Vec::with_capacity(shares.len());
    let mut indices = Vec::with_capacity(shares.len());
    let mut expected = None;
    for path in shares {
        let mut f = regular(path, true)?;
        let (set, x) = ShareSet::read(&mut f)?;
        if usize::from(set.threshold) != shares.len()
            || indices.contains(&x)
            || expected.as_ref().is_some_and(|s| s != &set)
        {
            return Err(invalid());
        }
        expected = Some(set);
        indices.push(x);
        inputs.push(f);
    }
    let set = expected.ok_or_else(invalid)?;
    let ws = weights(&indices);
    staged(output, |out| {
        prefix(out, &set.header)?;
        for _ in 0..=set.header.blocks() {
            let mut record = Zeroizing::new(vec![0; set.header.record_key_bytes()]);
            for (f, &w) in inputs.iter_mut().zip(&ws) {
                let share = exact(f, record.len())?;
                for (s, &y) in record.iter_mut().zip(share.iter()) {
                    *s ^= mul(w, y);
                }
            }
            validate_record(&set.header, &record)?;
            out.write_all(&record)?;
        }
        for f in &mut inputs {
            eof(f)?;
        }
        Ok(())
    })?;
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_and_shamir_examples() {
        assert_eq!(mul(0x57, 0x83), 0xc1);
        for x in 1..=255 {
            assert_eq!(mul(x, inv(x)), 1);
        }
        for secret in [0, 1, 0x42, 255] {
            for a in 1..=5 {
                for b in a + 1..=5 {
                    for c in b + 1..=5 {
                        let xs = [a, b, c];
                        let ws = weights(&xs);
                        let recovered = xs.iter().zip(ws).fold(0, |r, (&x, w)| {
                            r ^ mul(w, evaluate(secret, &[0x23, 0x99], x))
                        });
                        assert_eq!(recovered, secret);
                    }
                }
            }
        }
    }

    #[test]
    fn one_share_uniform_for_two_of_two() {
        for secret in [0, 1, 0x42, 255] {
            for x in [1, 2] {
                let mut counts = [0u16; 256];
                for a in 0..=255 {
                    counts[usize::from(evaluate(secret, &[a], x))] += 1;
                }
                assert_eq!(counts, [1; 256]);
            }
        }
    }
}

#[cfg(test)]
mod exhaustive_field_tests {
    use super::{inv, mul};

    #[test]
    fn all_gf256_products_match_polynomial_reference() {
        for a in 0u8..=255 {
            for b in 0u8..=255 {
                let mut product = 0u16;
                for i in 0..8 {
                    if b & (1 << i) != 0 {
                        product ^= u16::from(a) << i;
                    }
                }
                for i in (8..=14).rev() {
                    if product & (1 << i) != 0 {
                        product ^= 0x11b << (i - 8);
                    }
                }
                assert_eq!(u16::from(mul(a, b)), product, "{a} * {b}");
            }
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
        }
    }
}
