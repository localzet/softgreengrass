//! Experimental deterministic authenticated record construction.
//! The outer AES-GCM-SIV layer hides the inner synthetic IV.
use super::{hm, km, xor, Error};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn synthetic(r: &[u8; 72], m: &[u8], k: &[u8]) -> Result<Zeroizing<[u8; 64]>, Error> {
    let mut x = Zeroizing::new(Vec::with_capacity(73 + m.len()));
    x.push(0x10);
    x.extend_from_slice(r);
    x.extend_from_slice(m);
    let mut s = Zeroizing::new([0u8; 64]);
    km(&k[..64], &x, &mut s[..]);
    let other = Zeroizing::new(hm(&k[64..128], &x)?);
    xor(&mut s[..], &other[..]);
    Ok(s)
}

fn stream(r: &[u8; 72], s: &[u8; 64], m: &[u8], k: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut c = Zeroizing::new(m.to_vec());
    let mut x = Zeroizing::new([0u8; 141]);
    x[0] = 0x11;
    x[1..73].copy_from_slice(r);
    x[73..137].copy_from_slice(s);
    let mut buf = Zeroizing::new([0u8; 4096]);
    for (i, chunk) in c.chunks_mut(4096).enumerate() {
        x[137..].copy_from_slice(&(i as u32).to_be_bytes());
        km(&k[128..192], &x[..], &mut buf[..]);
        xor(chunk, &buf[..]);
    }
    x[0] = 0x12;
    for (i, chunk) in c.chunks_mut(64).enumerate() {
        x[137..].copy_from_slice(&(i as u32).to_be_bytes());
        let buf = Zeroizing::new(hm(&k[192..256], &x[..])?);
        xor(chunk, &buf[..]);
    }
    Ok(c)
}

pub(super) fn seal(r: &[u8; 72], n: &[u8; 12], m: &[u8], k: &[u8]) -> Result<Vec<u8>, Error> {
    let s = synthetic(r, m, k)?;
    let mut inner = stream(r, &s, m, k)?;
    inner.extend_from_slice(&s[..]);
    Aes256GcmSiv::new_from_slice(&k[256..288])
        .map_err(|_| Error::Format)?
        .encrypt(
            n.into(),
            Payload {
                msg: &inner,
                aad: r,
            },
        )
        .map_err(|_| Error::Authentication)
}

pub(super) fn open(
    r: &[u8; 72],
    n: &[u8; 12],
    rec: &[u8],
    k: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let inner = Zeroizing::new(
        Aes256GcmSiv::new_from_slice(&k[256..288])
            .map_err(|_| Error::Format)?
            .decrypt(n.into(), Payload { msg: rec, aad: r })
            .map_err(|_| Error::Authentication)?,
    );
    let (c, s) = inner.split_at(inner.len().checked_sub(64).ok_or(Error::Format)?);
    let s: &[u8; 64] = s.try_into().map_err(|_| Error::Format)?;
    let m = stream(r, s, c, k)?;
    let expected = synthetic(r, &m, k)?;
    if !bool::from(expected.as_slice().ct_eq(s)) {
        return Err(Error::Authentication);
    }
    Ok(m)
}

const COMMIT_DOMAIN: &[u8] = b"SGG4/FORTRESS-C-SIV/commit/v1\0";
const COMMIT_BYTES: usize = 128;

fn commitment(r: &[u8; 72], outer: &[u8], k: &[u8]) -> [u8; COMMIT_BYTES] {
    // All fields have fixed or header-determined lengths. Both hashes receive
    // the same injectively encoded tuple, including the complete outer record.
    let mut a = Sha512::new();
    a.update(COMMIT_DOMAIN);
    a.update(r);
    a.update(outer);
    a.update(k);
    let mut b = Sha3_512::new();
    b.update(COMMIT_DOMAIN);
    b.update(r);
    b.update(outer);
    b.update(k);
    let mut out = [0u8; COMMIT_BYTES];
    out[..64].copy_from_slice(&a.finalize());
    out[64..].copy_from_slice(&b.finalize());
    out
}

pub(super) fn seal_committing(
    r: &[u8; 72],
    n: &[u8; 12],
    m: &[u8],
    k: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut outer = seal(r, n, m, k)?;
    let binding = commitment(r, &outer, k);
    outer.extend_from_slice(&binding);
    Ok(outer)
}

pub(super) fn open_committing(
    r: &[u8; 72],
    n: &[u8; 12],
    rec: &[u8],
    k: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (outer, binding) = rec.split_at(rec.len().checked_sub(COMMIT_BYTES).ok_or(Error::Format)?);
    let expected = commitment(r, outer, k);
    if !bool::from(expected.as_slice().ct_eq(binding)) {
        return Err(Error::Authentication);
    }
    open(r, n, outer, k)
}
