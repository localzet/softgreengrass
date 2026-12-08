#![forbid(unsafe_code)]
//! Isolated research harness, not a supported transport or interoperable format.
//! HQC v5.0-era RC backend; never use for sensitive production keys.

use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use hmac::{Hmac, Mac};
use hqc_kem::hqc256;
use ml_kem::{
    ml_kem_1024::Ciphertext as MlCiphertext, Decapsulate, DecapsulationKey1024, Encapsulate,
    EncapsulationKey1024, KeyExport, TryKeyInit,
};
use sha2::Sha512;
use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"SGG/HQC-LAB/v0/hqc-kem-0.1.0-rc.0\0";
const ML_LEN: usize = 1568;
const HQC_PK_LEN: usize = 7237;
const HQC_CT_LEN: usize = 14421;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LabError;

fn random(bytes: &mut [u8]) -> Result<(), LabError> {
    getrandom::getrandom(bytes).map_err(|_| LabError)
}

/// Deliberately no stable serialization or production key-store integration.
pub struct Recipient {
    ml: DecapsulationKey1024,
    hqc: hqc256::DecapsulationKey,
    public: Public,
}

pub struct Public {
    ml: Vec<u8>,
    hqc: Vec<u8>,
}

pub struct Packet {
    ml: Vec<u8>,
    hqc: Vec<u8>,
    encrypted: Vec<u8>,
}

impl Recipient {
    pub fn generate() -> Result<Self, LabError> {
        let mut ml_seed = Zeroizing::new([0u8; 64]);
        let mut hqc_seed = Zeroizing::new([0u8; 32]);
        random(&mut ml_seed[..])?;
        random(&mut hqc_seed[..])?;
        let ml = DecapsulationKey1024::from_seed((*ml_seed).into());
        let (ek, hqc) = hqc256::generate_key_deterministic(&hqc_seed);
        let public = Public {
            ml: ml.encapsulation_key().to_bytes().to_vec(),
            hqc: ek.as_ref().to_vec(),
        };
        if public.ml.len() != ML_LEN || public.hqc.len() != HQC_PK_LEN {
            return Err(LabError);
        }
        Ok(Self { ml, hqc, public })
    }

    pub fn public(&self) -> &Public {
        &self.public
    }

    pub fn unwrap(
        &self,
        context: &[u8; 64],
        packet: &Packet,
    ) -> Result<Zeroizing<Vec<u8>>, LabError> {
        if packet.ml.len() != ML_LEN
            || packet.hqc.len() != HQC_CT_LEN
            || !(48..=336).contains(&packet.encrypted.len())
        {
            return Err(LabError);
        }
        let ml = MlCiphertext::try_from(packet.ml.as_slice()).map_err(|_| LabError)?;
        let hqc = hqc256::Ciphertext::try_from(packet.hqc.as_slice()).map_err(|_| LabError)?;
        let a = Zeroizing::new(self.ml.decapsulate(&ml));
        let b = self.hqc.decapsulate(&hqc);
        let t = transcript(context, &self.public, packet);
        let key = combine(&a[..], b.as_ref(), &t)?;
        let out = Aes256GcmSiv::new_from_slice(&key[..])
            .map_err(|_| LabError)?
            .decrypt(
                (&[0; 12]).into(),
                Payload {
                    msg: &packet.encrypted,
                    aad: &t,
                },
            )
            .map_err(|_| LabError)?;
        Ok(Zeroizing::new(out))
    }
}

fn transcript(context: &[u8; 64], public: &Public, packet: &Packet) -> Vec<u8> {
    let mut t = DOMAIN.to_vec();
    t.extend_from_slice(context);
    t.extend_from_slice(&public.ml);
    t.extend_from_slice(&public.hqc);
    t.extend_from_slice(&packet.ml);
    t.extend_from_slice(&packet.hqc);
    t
}

fn combine(a: &[u8], b: &[u8], t: &[u8]) -> Result<Zeroizing<[u8; 32]>, LabError> {
    if a.len() != 32 || b.len() != 32 {
        return Err(LabError);
    }
    let mut out = Zeroizing::new([0; 32]);
    let mut x = Kmac::v256(a, b"SGG/HQC-LAB/ML-KEM");
    x.update(t);
    x.finalize(&mut out[..]);
    let mut y = <Hmac<Sha512> as Mac>::new_from_slice(b).map_err(|_| LabError)?;
    y.update(b"SGG/HQC-LAB/HQC\0");
    y.update(t);
    let z = Zeroizing::new(y.finalize().into_bytes());
    for (v, w) in out.iter_mut().zip(z.iter()) {
        *v ^= *w;
    }
    Ok(out)
}

/// A laboratory envelope, not SGG4 packet encoding. Only independent random
/// computational secrets; no OTP, no sender authentication, no replay claim.
pub fn wrap(context: &[u8; 64], public: &Public, body: &[u8]) -> Result<Packet, LabError> {
    if !(32..=320).contains(&body.len())
        || public.ml.len() != ML_LEN
        || public.hqc.len() != HQC_PK_LEN
    {
        return Err(LabError);
    }
    let ek = EncapsulationKey1024::new_from_slice(&public.ml).map_err(|_| LabError)?;
    let hqc = hqc256::EncapsulationKey::try_from(public.hqc.as_slice()).map_err(|_| LabError)?;
    let (ct, ss) = ek.encapsulate();
    let a = Zeroizing::new(ss);
    let mut m = Zeroizing::new([0u8; 32]);
    let mut salt = [0u8; 16];
    random(&mut m[..])?;
    random(&mut salt)?;
    let (ct_hqc, b) = hqc
        .encapsulate_deterministic(&m[..], &salt)
        .map_err(|_| LabError)?;
    let mut packet = Packet {
        ml: ct.to_vec(),
        hqc: ct_hqc.as_ref().to_vec(),
        encrypted: Vec::new(),
    };
    if packet.ml.len() != ML_LEN || packet.hqc.len() != HQC_CT_LEN {
        return Err(LabError);
    }
    let t = transcript(context, public, &packet);
    let key = combine(&a[..], b.as_ref(), &t)?;
    packet.encrypted = Aes256GcmSiv::new_from_slice(&key[..])
        .map_err(|_| LabError)?
        .encrypt(
            (&[0; 12]).into(),
            Payload { msg: body, aad: &t },
        )
        .map_err(|_| LabError)?;
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_pq_families_and_rejection() {
        let recipient = Recipient::generate().unwrap();
        let other = Recipient::generate().unwrap();
        let context = [0x42; 64];
        for size in [32, 256, 288, 320] {
            let body = vec![0x51; size];
            let mut packet = wrap(&context, recipient.public(), &body).unwrap();
            assert_eq!(packet.encrypted.len(), size + 16);
            assert_eq!(&recipient.unwrap(&context, &packet).unwrap()[..], &body);
            assert!(other.unwrap(&context, &packet).is_err());
            assert!(recipient.unwrap(&[0x43; 64], &packet).is_err());
            packet.ml[0] ^= 1;
            assert!(recipient.unwrap(&context, &packet).is_err());
            packet.ml[0] ^= 1;
            packet.hqc[0] ^= 1;
            assert!(recipient.unwrap(&context, &packet).is_err());
            packet.hqc[0] ^= 1;
            packet.encrypted[0] ^= 1;
            assert!(recipient.unwrap(&context, &packet).is_err());
            packet.encrypted[0] ^= 1;
            let fresh = wrap(&context, recipient.public(), &body).unwrap();
            let old = std::mem::replace(&mut packet.hqc, fresh.hqc);
            assert!(recipient.unwrap(&context, &packet).is_err());
            packet.hqc = old;
            assert_eq!(&recipient.unwrap(&context, &packet).unwrap()[..], &body);
        }
        assert!(wrap(&context, recipient.public(), &[0; 31]).is_err());
        assert!(wrap(&context, recipient.public(), &[0; 321]).is_err());
    }

    #[test]
    fn combiner_binds_independent_branches_and_context() {
        let a = [0x11; 32];
        let b = [0x22; 32];
        let baseline = combine(&a, &b, b"transcript").unwrap();
        assert_ne!(
            &baseline[..],
            &combine(&[0x12; 32], &b, b"transcript").unwrap()[..]
        );
        assert_ne!(
            &baseline[..],
            &combine(&a, &[0x23; 32], b"transcript").unwrap()[..]
        );
        assert_ne!(&baseline[..], &combine(&a, &b, b"changed").unwrap()[..]);
    }
}
