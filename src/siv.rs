//! Experimental deterministic authenticated record construction.
//! The outer AES-GCM-SIV layer hides the inner synthetic IV.
use super::{hm, km, xor, Error};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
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

fn stream(
    r: &[u8; 72],
    s: &[u8; 64],
    m: &[u8],
    k: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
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

pub(super) fn seal(
    r: &[u8; 72],
    n: &[u8; 12],
    m: &[u8],
    k: &[u8],
) -> Result<Vec<u8>, Error> {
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
