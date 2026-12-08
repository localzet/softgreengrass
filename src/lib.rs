#![forbid(unsafe_code)]
//! Low-level research record engine. Never reuse a key/nonce or an OTP.
//! No file publication or key lifecycle guarantees are provided by this API.
use aes::Aes256;
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use chacha20poly1305::ChaCha20Poly1305;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use subtle::ConstantTimeEq;
use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Format,
    Authentication,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Format => "invalid SGG4 format",
            Self::Authentication => "authentication failed",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Suite {
    CoreSiv = 1,
    Fortress2 = 2,
    Absolute521 = 3,
    Fortress3 = 4,
    CoreStream = 5,
    Absolute255 = 6,
    FortressC = 7,
    FortressSiv = 8,
    FortressCSiv = 9,
}
impl TryFrom<u16> for Suite {
    type Error = Error;
    fn try_from(v: u16) -> Result<Self, Error> {
        Ok(match v {
            1 => Self::CoreSiv,
            2 => Self::Fortress2,
            3 => Self::Absolute521,
            4 => Self::Fortress3,
            5 => Self::CoreStream,
            6 => Self::Absolute255,
            7 => Self::FortressC,
            8 => Self::FortressSiv,
            9 => Self::FortressCSiv,
            _ => return Err(Error::Format),
        })
    }
}
impl Suite {
    pub fn tag_bytes(self) -> usize {
        match self {
            Self::CoreSiv | Self::CoreStream => 16,
            Self::Fortress2 => 128,
            Self::Fortress3 => 144,
            Self::FortressC => 272,
            Self::FortressSiv => 80,
            Self::FortressCSiv => 208,
            Self::Absolute521 => 66,
            Self::Absolute255 => 32,
        }
    }
    pub fn static_key_bytes(self) -> Option<usize> {
        match self {
            Self::CoreSiv | Self::CoreStream => Some(32),
            Self::Fortress2 => Some(256),
            Self::Fortress3 | Self::FortressC => Some(320),
            Self::FortressSiv | Self::FortressCSiv => Some(288),
            _ => None,
        }
    }
    fn field(self) -> Option<(BigUint, usize, usize)> {
        match self {
            Self::Absolute521 => Some(((BigUint::from(1u8) << 521usize) - 1u8, 64, 66)),
            Self::Absolute255 => Some(((BigUint::from(1u8) << 255usize) - 19u8, 31, 32)),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Header {
    raw: [u8; 64],
    suite: Suite,
    block: usize,
    blocks: u64,
}
impl Header {
    pub fn new(suite: Suite, block: usize, blocks: u64, id: [u8; 32]) -> Result<Self, Error> {
        if !matches!(block, 4096 | 65536 | 1048576) || !(1..(1 << 20)).contains(&blocks) {
            return Err(Error::Format);
        }
        let mut raw = [0u8; 64];
        raw[..8].copy_from_slice(b"SGGRASS4");
        raw[8..10].copy_from_slice(&(suite as u16).to_be_bytes());
        raw[12..16].copy_from_slice(&(block as u32).to_be_bytes());
        raw[16..24].copy_from_slice(&blocks.to_be_bytes());
        raw[24..56].copy_from_slice(&id);
        Ok(Self {
            raw,
            suite,
            block,
            blocks,
        })
    }
    pub fn parse(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != 64
            || &raw[..8] != b"SGGRASS4"
            || raw[10..12] != [0; 2]
            || raw[56..64] != [0; 8]
        {
            return Err(Error::Format);
        }
        Self::new(
            Suite::try_from(u16::from_be_bytes(
                raw[8..10].try_into().map_err(|_| Error::Format)?,
            ))?,
            u32::from_be_bytes(raw[12..16].try_into().map_err(|_| Error::Format)?) as usize,
            u64::from_be_bytes(raw[16..24].try_into().map_err(|_| Error::Format)?),
            raw[24..56].try_into().map_err(|_| Error::Format)?,
        )
    }
    pub fn bytes(&self) -> &[u8; 64] {
        &self.raw
    }
    pub fn suite(&self) -> Suite {
        self.suite
    }
    pub fn block(&self) -> usize {
        self.block
    }
    pub fn blocks(&self) -> u64 {
        self.blocks
    }
    pub fn record_key_bytes(&self) -> usize {
        self.suite
            .static_key_bytes()
            .unwrap_or(self.block + 2 * self.suite.tag_bytes())
    }
    pub fn object_bytes(&self) -> u64 {
        64 + (self.blocks + 1) * (self.block + self.suite.tag_bytes()) as u64
    }
    pub fn envelope_bytes(&self) -> u64 {
        72 + match self.suite.static_key_bytes() {
            Some(n) => n as u64,
            None => (self.blocks + 1) * self.record_key_bytes() as u64,
        }
    }
    pub fn validate_envelope_prefix(&self, prefix: &[u8], length: u64) -> Result<(), Error> {
        if prefix.len() != 72
            || &prefix[..8] != b"SGG4KEY1"
            || &prefix[8..] != self.bytes()
            || length != self.envelope_bytes()
        {
            return Err(Error::Format);
        }
        Ok(())
    }
    fn args(&self, j: u64, k: &[u8]) -> Result<([u8; 72], [u8; 12]), Error> {
        if j > self.blocks || k.len() != self.record_key_bytes() {
            return Err(Error::Format);
        }
        let mut r = [0; 72];
        r[..64].copy_from_slice(&self.raw);
        r[64..].copy_from_slice(&j.to_be_bytes());
        let mut n = [0; 12];
        n[4..].copy_from_slice(&j.to_be_bytes());
        Ok((r, n))
    }
}
fn km(k: &[u8], x: &[u8], out: &mut [u8]) {
    let mut h = Kmac::v256(k, b"SGG4");
    h.update(x);
    h.finalize(out);
}
fn hm(k: &[u8], x: &[u8]) -> Result<[u8; 64], Error> {
    let mut h = <Hmac<Sha512> as Mac>::new_from_slice(k).map_err(|_| Error::Format)?;
    h.update(x);
    Ok(h.finalize().into_bytes().into())
}
fn xor(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= *y;
    }
}
fn stream(s: Suite, k: &[u8], r: &[u8; 72], j: u64, m: &[u8]) -> Result<Vec<u8>, Error> {
    let mut c = m.to_vec();
    let mut x = [0; 77];
    x[0] = 1;
    x[1..73].copy_from_slice(r);
    let mut buf = Zeroizing::new([0u8; 4096]);
    for (i, ch) in c.chunks_mut(4096).enumerate() {
        x[73..].copy_from_slice(&(i as u32).to_be_bytes());
        km(&k[..64], &x, &mut buf[..]);
        xor(ch, &buf[..]);
    }
    for (i, ch) in c.chunks_mut(64).enumerate() {
        x[73..].copy_from_slice(&(i as u32).to_be_bytes());
        let b = Zeroizing::new(hm(&k[64..128], &x)?);
        xor(ch, &b[..]);
    }
    if matches!(s, Suite::Fortress3 | Suite::FortressC) {
        let mut iv = [0; 16];
        iv[..8].copy_from_slice(&j.to_be_bytes());
        let mut cipher = ctr::Ctr128BE::<Aes256>::new_from_slices(&k[256..288], &iv)
            .map_err(|_| Error::Format)?;
        cipher.apply_keystream(&mut c);
    }
    Ok(c)
}
fn tags(s: Suite, k: &[u8], r: &[u8; 72], c: &[u8]) -> Result<Vec<u8>, Error> {
    let mut x = Vec::with_capacity(73 + c.len());
    x.push(2);
    x.extend(r);
    x.extend(c);
    let mut t = vec![0; 64];
    km(&k[128..192], &x, &mut t);
    t.extend(hm(&k[192..256], &x)?);
    if matches!(s, Suite::Fortress3 | Suite::FortressC) {
        let mut a =
            <cmac::Cmac<Aes256> as Mac>::new_from_slice(&k[288..320]).map_err(|_| Error::Format)?;
        a.update(&x);
        t.extend(a.finalize().into_bytes());
    }
    if s == Suite::FortressC {
        // Fixed-length encoding: domain || complete 320-byte key || 72-byte D_j.
        // Each hash receives exactly the same injectively encoded tuple.
        let mut a = Sha512::new();
        Digest::update(&mut a, b"SGG4/FORTRESS-C/commit/v1\0");
        Digest::update(&mut a, k);
        Digest::update(&mut a, r);
        t.extend(a.finalize());
        let mut b = Sha3_512::new();
        Digest::update(&mut b, b"SGG4/FORTRESS-C/commit/v1\0");
        Digest::update(&mut b, k);
        Digest::update(&mut b, r);
        t.extend(b.finalize());
    }
    Ok(t)
}
// Variable-time reference field arithmetic. Do not claim side-channel resistance.
fn absolute_tag(h: &Header, k: &[u8], r: &[u8; 72], c: &[u8]) -> Result<Vec<u8>, Error> {
    let (p, w, t) = h.suite.field().ok_or(Error::Format)?;
    let a = BigUint::from_bytes_be(&k[h.block..h.block + t]);
    let z = BigUint::from_bytes_be(&k[h.block + t..]);
    if a >= p || z >= p {
        return Err(Error::Format);
    }
    let mut x = Vec::with_capacity(72 + c.len());
    x.extend(r);
    x.extend(c);
    let mut v = BigUint::from(0u8);
    for chunk in x.chunks(w) {
        let mut b = chunk.to_vec();
        b.resize(w, 0);
        v = ((v + BigUint::from_bytes_be(&b)) * &a) % &p;
    }
    let v = ((v + z) % p).to_bytes_be();
    let mut out = vec![0; t];
    out[t - v.len()..].copy_from_slice(&v);
    Ok(out)
}
pub fn seal_record(h: &Header, j: u64, m: &[u8], k: &[u8]) -> Result<Vec<u8>, Error> {
    let (r, n) = h.args(j, k)?;
    if m.len() != h.block {
        return Err(Error::Format);
    }
    let payload = Payload { msg: m, aad: &r };
    match h.suite {
        Suite::FortressSiv => siv::seal(&r, &n, m, k),
        Suite::FortressCSiv => siv::seal_committing(&r, &n, m, k),
        Suite::CoreSiv => Aes256GcmSiv::new_from_slice(k)
            .map_err(|_| Error::Format)?
            .encrypt((&n).into(), payload)
            .map_err(|_| Error::Authentication),
        Suite::CoreStream => ChaCha20Poly1305::new_from_slice(k)
            .map_err(|_| Error::Format)?
            .encrypt((&n).into(), payload)
            .map_err(|_| Error::Authentication),
        Suite::Fortress2 | Suite::Fortress3 | Suite::FortressC => {
            let mut c = stream(h.suite, k, &r, j, m)?;
            let t = tags(h.suite, k, &r, &c)?;
            c.extend(t);
            Ok(c)
        }
        _ => {
            let mut c = m.to_vec();
            xor(&mut c, &k[..h.block]);
            let t = absolute_tag(h, k, &r, &c)?;
            c.extend(t);
            Ok(c)
        }
    }
}
pub fn open_record(h: &Header, j: u64, rec: &[u8], k: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (r, n) = h.args(j, k)?;
    if rec.len() != h.block + h.suite.tag_bytes() {
        return Err(Error::Format);
    }
    let payload = Payload { msg: rec, aad: &r };
    let plain = match h.suite {
        Suite::FortressSiv => return siv::open(&r, &n, rec, k),
        Suite::FortressCSiv => return siv::open_committing(&r, &n, rec, k),
        Suite::CoreSiv => Aes256GcmSiv::new_from_slice(k)
            .map_err(|_| Error::Format)?
            .decrypt((&n).into(), payload)
            .map_err(|_| Error::Authentication)?,
        Suite::CoreStream => ChaCha20Poly1305::new_from_slice(k)
            .map_err(|_| Error::Format)?
            .decrypt((&n).into(), payload)
            .map_err(|_| Error::Authentication)?,
        s => {
            let (c, t) = rec.split_at(h.block);
            let expected = if s.static_key_bytes().is_some() {
                tags(s, k, &r, c)?
            } else {
                absolute_tag(h, k, &r, c)?
            };
            if !bool::from(expected.as_slice().ct_eq(t)) {
                return Err(Error::Authentication);
            }
            if s.static_key_bytes().is_some() {
                stream(s, k, &r, j, c)?
            } else {
                let mut m = c.to_vec();
                xor(&mut m, &k[..h.block]);
                m
            }
        }
    };
    Ok(Zeroizing::new(plain))
}

mod siv;

#[cfg(unix)]
pub mod container;
#[cfg(unix)]
pub mod hybrid;
#[cfg(unix)]
pub mod multiverse;
#[cfg(unix)]
pub mod signatures;
#[cfg(unix)]
pub mod threshold;
#[cfg(unix)]
pub mod version_guard;

pub mod oram;
