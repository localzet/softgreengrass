//! Experimental recipient-only key transport. Never wraps ABSOLUTE keys.
use crate::{
    container::{absent, eof, exact, invalid, regular, rng, staged},
    hm, km, Header,
};
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use curve25519_dalek::{constants::X25519_BASEPOINT, montgomery::MontgomeryPoint};
use ml_kem::{
    ml_kem_1024::Ciphertext, Decapsulate, DecapsulationKey1024, Encapsulate, EncapsulationKey1024,
    KeyExport, TryKeyInit,
};
use sha2::{Digest, Sha512};
use std::{
    io::{self, Write},
    path::Path,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const PK_MAGIC: &[u8; 8] = b"SGG4HPK1";
const SK_MAGIC: &[u8; 8] = b"SGG4HSK1";
const WRAP_MAGIC: &[u8; 8] = b"SGG4HPQ1";
const ML_BYTES: usize = 1568;
const PK_BYTES: usize = 1608;
const SK_BYTES: usize = 104;
const PREFIX: usize = 1736;
const DOMAIN: &[u8] = b"SGG4/HYBRID-PQ/v1\0";

// RFC 7748 X25519 uses clamped Montgomery multiplication. No Edwards
// or Ristretto operation is exposed. Reject all-zero results at both ends.
fn x_public(secret: &[u8; 32]) -> [u8; 32] {
    X25519_BASEPOINT.mul_clamped(*secret).to_bytes()
}

fn x_shared(secret: &[u8; 32], public: [u8; 32]) -> io::Result<Zeroizing<[u8; 32]>> {
    let point = Zeroizing::new(MontgomeryPoint(public).mul_clamped(*secret));
    let out = Zeroizing::new(point.to_bytes());
    if bool::from(out.as_slice().ct_eq(&[0; 32])) {
        return Err(invalid());
    }
    Ok(out)
}

fn public_bytes(dk: &DecapsulationKey1024, x: &[u8; 32]) -> Vec<u8> {
    let mut p = Vec::with_capacity(PK_BYTES);
    p.extend_from_slice(PK_MAGIC);
    p.extend_from_slice(&dk.encapsulation_key().to_bytes());
    p.extend_from_slice(&x_public(x));
    p
}

fn private_parts(sk: &[u8]) -> io::Result<(DecapsulationKey1024, Zeroizing<[u8; 32]>)> {
    if sk.len() != SK_BYTES || &sk[..8] != SK_MAGIC {
        return Err(invalid());
    }
    let seed = Zeroizing::new(<[u8; 64]>::try_from(&sk[8..72]).map_err(|_| invalid())?);
    let x = Zeroizing::new(<[u8; 32]>::try_from(&sk[72..]).map_err(|_| invalid())?);
    Ok((DecapsulationKey1024::from_seed((*seed).into()), x))
}

fn public_parts(pk: &[u8]) -> io::Result<(EncapsulationKey1024, [u8; 32])> {
    if pk.len() != PK_BYTES || &pk[..8] != PK_MAGIC {
        return Err(invalid());
    }
    let ek = EncapsulationKey1024::new_from_slice(&pk[8..8 + ML_BYTES]).map_err(|_| invalid())?;
    let x = <[u8; 32]>::try_from(&pk[8 + ML_BYTES..]).map_err(|_| invalid())?;
    Ok((ek, x))
}

fn fingerprint(pk: &[u8]) -> [u8; 64] {
    Sha512::digest(pk).into()
}

fn transcript(pk: &[u8], prefix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + pk.len() + prefix.len());
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(pk);
    out.extend_from_slice(prefix);
    out
}

fn combine(ml: &[u8], dh: &[u8], info: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    km(ml, info, &mut key[..]);
    let other = Zeroizing::new(hm(dh, info).map_err(|_| invalid())?);
    for (a, b) in key.iter_mut().zip(other.iter()) {
        *a ^= *b;
    }
    Ok(key)
}

fn envelope_header(env: &[u8]) -> io::Result<Header> {
    if env.len() < 72 {
        return Err(invalid());
    }
    let h = Header::parse(&env[8..72]).map_err(|_| invalid())?;
    if h.suite().static_key_bytes().is_none() {
        return Err(invalid());
    }
    h.validate_envelope_prefix(&env[..72], env.len() as u64)
        .map_err(|_| invalid())?;
    Ok(h)
}

/// Generate recipient key files. Public key authentication is out of band.
pub fn keygen(secret: &Path, public: &Path) -> io::Result<()> {
    absent(secret)?;
    absent(public)?;
    if secret == public {
        return Err(invalid());
    }
    let mut sk = Zeroizing::new([0u8; SK_BYTES]);
    sk[..8].copy_from_slice(SK_MAGIC);
    rng(&mut sk[8..])?;
    let (dk, x) = private_parts(&sk[..])?;
    let pk = public_bytes(&dk, &x);
    staged(secret, |f| f.write_all(&sk[..]))?;
    staged(public, |f| f.write_all(&pk))
}

/// Wrap a freshly generated computational SGG4 key envelope for an
/// independently authenticated recipient public key.
pub fn wrap(envelope: &[u8], pk: &[u8]) -> io::Result<Vec<u8>> {
    let h = envelope_header(envelope)?;
    let (ek, recipient) = public_parts(pk)?;
    let mut ephemeral = Zeroizing::new([0u8; 32]);
    rng(&mut ephemeral[..])?;
    let dh = x_shared(&ephemeral, recipient)?;
    let (ct, ss) = ek.encapsulate();
    let ss = Zeroizing::new(ss);
    let mut out = Vec::with_capacity(PREFIX + envelope.len() - 72 + 16);
    out.extend_from_slice(WRAP_MAGIC);
    out.extend_from_slice(h.bytes());
    out.extend_from_slice(&fingerprint(pk));
    out.extend_from_slice(&ct);
    out.extend_from_slice(&x_public(&ephemeral));
    let info = transcript(pk, &out);
    let key = combine(&ss[..], &dh[..], &info)?;
    let encrypted = Aes256GcmSiv::new_from_slice(&key[..])
        .map_err(|_| invalid())?
        .encrypt(
            (&[0u8; 12]).into(),
            Payload {
                msg: &envelope[72..],
                aad: &info,
            },
        )
        .map_err(|_| invalid())?;
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// Recover a computational envelope. No sender authentication or forward
/// secrecy; all accepted packets require successful AEAD verification.
pub fn unwrap(packet: &[u8], secret: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    if packet.len() < PREFIX || &packet[..8] != WRAP_MAGIC {
        return Err(invalid());
    }
    let h = Header::parse(&packet[8..72]).map_err(|_| invalid())?;
    let size = h.suite().static_key_bytes().ok_or_else(invalid)?;
    if packet.len() != PREFIX + size + 16 {
        return Err(invalid());
    }
    let (dk, x) = private_parts(secret)?;
    let pk = public_bytes(&dk, &x);
    if !bool::from(fingerprint(&pk).as_slice().ct_eq(&packet[72..136])) {
        return Err(invalid());
    }
    let ct = Ciphertext::try_from(&packet[136..136 + ML_BYTES]).map_err(|_| invalid())?;
    let sender = <[u8; 32]>::try_from(&packet[136 + ML_BYTES..PREFIX]).map_err(|_| invalid())?;
    let dh = x_shared(&x, sender)?;
    // ML-KEM performs implicit rejection. AEAD detects the wrong shared secret.
    let ss = Zeroizing::new(dk.decapsulate(&ct));
    let info = transcript(&pk, &packet[..PREFIX]);
    let key = combine(&ss[..], &dh[..], &info)?;
    let body = Zeroizing::new(
        Aes256GcmSiv::new_from_slice(&key[..])
            .map_err(|_| invalid())?
            .decrypt(
                (&[0u8; 12]).into(),
                Payload {
                    msg: &packet[PREFIX..],
                    aad: &info,
                },
            )
            .map_err(|_| invalid())?,
    );
    let mut out = Zeroizing::new(Vec::with_capacity(72 + size));
    out.extend_from_slice(b"SGG4KEY1");
    out.extend_from_slice(h.bytes());
    out.extend_from_slice(&body);
    envelope_header(&out)?;
    Ok(out)
}

fn read_bounded(path: &Path, secret: bool, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut f = regular(path, secret)?;
    let len = f.metadata()?.len();
    if len > max as u64 {
        return Err(invalid());
    }
    let data = exact(&mut f, len as usize)?;
    eof(&mut f)?;
    Ok(data)
}

pub fn wrap_file(envelope: &Path, public: &Path, output: &Path) -> io::Result<()> {
    absent(output)?;
    let env = read_bounded(envelope, true, 72 + 320)?;
    let pk = read_bounded(public, false, PK_BYTES)?;
    let packet = wrap(&env, &pk)?;
    staged(output, |f| f.write_all(&packet))
}

pub fn unwrap_file(packet: &Path, secret: &Path, output: &Path) -> io::Result<()> {
    absent(output)?;
    let p = read_bounded(packet, false, PREFIX + 320 + 16)?;
    let sk = read_bounded(secret, true, SK_BYTES)?;
    let env = unwrap(&p, &sk)?;
    staged(output, |f| f.write_all(&env))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7748_x25519_agreement() {
        let bytes = |s: &str| <[u8; 32]>::try_from(hex::decode(s).unwrap()).unwrap();
        let alice = bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob = bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let a = bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let b = bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x_public(&alice), a);
        assert_eq!(x_public(&bob), b);
        assert_eq!(*x_shared(&alice, b).unwrap(), shared);
        assert_eq!(*x_shared(&bob, a).unwrap(), shared);
        assert!(x_shared(&alice, [0; 32]).is_err());
        let mut one = [0; 32];
        one[0] = 1;
        assert!(x_shared(&alice, one).is_err());
        let mut noncanonical = b;
        noncanonical[31] ^= 0x80;
        assert_eq!(*x_shared(&alice, noncanonical).unwrap(), shared);
    }
}
