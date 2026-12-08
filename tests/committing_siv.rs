use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use softgreengrass::{open_record, seal_record, Header, Suite};

fn transcript(h: &Header, j: u64) -> Vec<u8> {
    let mut d = h.bytes().to_vec();
    d.extend_from_slice(&j.to_be_bytes());
    d
}

// Independent public-fixture encoder for adversarial layer-isolation tests.
fn bind(h: &Header, j: u64, outer: &[u8], k: &[u8]) -> Vec<u8> {
    let mut x = b"SGG4/FORTRESS-C-SIV/commit/v1\0".to_vec();
    x.extend_from_slice(&transcript(h, j));
    x.extend_from_slice(outer);
    x.extend_from_slice(k);
    let mut rec = outer.to_vec();
    rec.extend_from_slice(&Sha512::digest(&x));
    rec.extend_from_slice(&Sha3_512::digest(&x));
    rec
}

#[test]
fn committing_siv_record_binding_and_misuse() {
    let h = Header::new(Suite::FortressCSiv, 4096, 2, [0x51; 32]).unwrap();
    let k = [0x72; 288];
    let a = [0x12; 4096];
    let b = [0x23; 4096];
    let x = seal_record(&h, 1, &a, &k).unwrap();
    let y = seal_record(&h, 1, &b, &k).unwrap();
    assert_eq!(x.len(), 4096 + 208);
    assert_eq!(x, bind(&h, 1, &x[..4096 + 80], &k));
    assert_eq!(x, seal_record(&h, 1, &a, &k).unwrap());
    assert_ne!(x, y);
    let xor: Vec<u8> = x[..4096]
        .iter()
        .zip(&y[..4096])
        .map(|(a, b)| a ^ b)
        .collect();
    assert_ne!(xor, vec![0x31; 4096]);
    assert_eq!(&open_record(&h, 1, &x, &k).unwrap()[..], &a);
    assert_eq!(&open_record(&h, 1, &y, &k).unwrap()[..], &b);
    for offset in [0, 64, 128, 192, 256] {
        let mut wrong = k;
        wrong[offset] ^= 1;
        assert!(open_record(&h, 1, &x, &wrong).is_err());
    }
    for offset in [0, 4096, 4160, 4176, 4240, 4303] {
        let mut bad = x.clone();
        bad[offset] ^= 1;
        assert!(open_record(&h, 1, &bad, &k).is_err());
    }
    assert!(open_record(&h, 0, &x, &k).is_err());
    let other = Header::new(Suite::FortressCSiv, 4096, 2, [0x52; 32]).unwrap();
    assert!(open_record(&other, 1, &x, &k).is_err());
    let old = Header::new(Suite::FortressSiv, 4096, 2, [0x51; 32]).unwrap();
    assert!(open_record(&old, 1, &x[..4096 + 80], &k).is_err());
}

#[test]
fn all_three_checks_are_required() {
    let h = Header::new(Suite::FortressCSiv, 4096, 1, [0x23; 32]).unwrap();
    let k = [0x45; 288];
    let rec = seal_record(&h, 1, &[0x67; 4096], &k).unwrap();
    let outer = &rec[..4096 + 80];
    let mut bad = outer.to_vec();
    bad[0] ^= 1;
    // Valid complete-key commitment, invalid outer authentication.
    assert!(open_record(&h, 1, &bind(&h, 1, &bad, &k), &k).is_err());
    let d = transcript(&h, 1);
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&1u64.to_be_bytes());
    let aead = Aes256GcmSiv::new_from_slice(&k[256..]).unwrap();
    let inner = aead
        .decrypt(
            (&n).into(),
            Payload {
                msg: outer,
                aad: &d,
            },
        )
        .unwrap();
    for offset in [0, 4096, 4159] {
        let mut changed = inner.clone();
        changed[offset] ^= 1;
        let forged = aead
            .encrypt(
                (&n).into(),
                Payload {
                    msg: &changed,
                    aad: &d,
                },
            )
            .unwrap();
        // Both outer checks are valid, but the inner SIV must reject.
        assert!(open_record(&h, 1, &bind(&h, 1, &forged, &k), &k).is_err());
    }
}
