use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use softgreengrass::{open_record, seal_record, Header, Suite};

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

#[test]
fn repeated_context_regression_and_equality_leakage() {
    // Deliberate nonce misuse with public lab keys only.
    let old = Header::new(Suite::Fortress3, 4096, 1, [7; 32]).unwrap();
    let new = Header::new(Suite::FortressSiv, 4096, 1, [7; 32]).unwrap();
    let a = vec![0x11; 4096];
    let b = vec![0x22; 4096];
    let old_key = [0x33; 320];
    let key = [0x44; 288];
    let old_a = seal_record(&old, 1, &a, &old_key).unwrap();
    let old_b = seal_record(&old, 1, &b, &old_key).unwrap();
    assert_eq!(xor(&old_a[..4096], &old_b[..4096]), xor(&a, &b));
    let x = seal_record(&new, 1, &a, &key).unwrap();
    let y = seal_record(&new, 1, &b, &key).unwrap();
    assert_eq!(x.len(), 4096 + 80);
    assert_eq!(x, seal_record(&new, 1, &a, &key).unwrap());
    assert_ne!(x, y);
    assert_ne!(xor(&x[..4096], &y[..4096]), xor(&a, &b));
    assert_eq!(&open_record(&new, 1, &x, &key).unwrap()[..], &a);
    assert_eq!(&open_record(&new, 1, &y, &key).unwrap()[..], &b);
    assert!(open_record(&new, 0, &x, &key).is_err());
    let other = Header::new(Suite::FortressSiv, 4096, 1, [8; 32]).unwrap();
    assert!(open_record(&other, 1, &x, &key).is_err());
    for offset in [0, 64, 128, 192, 256] {
        let mut wrong = key;
        wrong[offset] ^= 1;
        assert!(open_record(&new, 1, &x, &wrong).is_err());
    }
}

#[test]
fn valid_outer_authentication_is_not_enough() {
    let h = Header::new(Suite::FortressSiv, 4096, 1, [0x55; 32]).unwrap();
    let key = [0x66; 288];
    let rec = seal_record(&h, 1, &[0x77; 4096], &key).unwrap();
    let mut r = h.bytes().to_vec();
    r.extend_from_slice(&1u64.to_be_bytes());
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&1u64.to_be_bytes());
    let outer = Aes256GcmSiv::new_from_slice(&key[256..288]).unwrap();
    let inner = outer
        .decrypt(
            (&n).into(),
            Payload {
                msg: &rec,
                aad: &r,
            },
        )
        .unwrap();
    for offset in [0, 4095, 4096, 4159] {
        let mut changed = inner.clone();
        changed[offset] ^= 1;
        let forged = outer
            .encrypt(
                (&n).into(),
                Payload {
                    msg: &changed,
                    aad: &r,
                },
            )
            .unwrap();
        assert!(open_record(&h, 1, &forged, &key).is_err());
    }
}
