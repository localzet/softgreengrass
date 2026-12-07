use softgreengrass::{open_record, seal_record, Header, Suite};

#[test]
fn full_key_binding_and_legacy_counterexample() {
    // All keys here are public fixtures, never real encryption keys.
    let key = [0x42; 320];
    let msg = vec![0x31; 4096];
    let old = Header::new(Suite::Fortress3, 4096, 1, [0x11; 32]).unwrap();
    let new = Header::new(Suite::FortressC, 4096, 1, [0x11; 32]).unwrap();
    let old_rec = seal_record(&old, 1, &msg, &key).unwrap();
    let new_rec = seal_record(&new, 1, &msg, &key).unwrap();
    assert_eq!(new_rec.len(), 4096 + 272);
    assert_eq!(&open_record(&new, 1, &new_rec, &key).unwrap()[..], &msg);
    for offset in [0, 64, 256] {
        let mut altered = key;
        altered[offset] ^= 1;
        // Original FORTRESS-3 authenticates ciphertext but does not bind stream keys.
        let different = open_record(&old, 1, &old_rec, &altered).unwrap();
        assert_ne!(&different[..], &msg);
        assert!(open_record(&new, 1, &new_rec, &altered).is_err());
    }
    for offset in [128, 192, 288] {
        let mut altered = key;
        altered[offset] ^= 1;
        assert!(open_record(&new, 1, &new_rec, &altered).is_err());
    }
    for offset in [0, 4096, 4160, 4224, 4240, 4304, 4367] {
        let mut altered = new_rec.clone();
        altered[offset] ^= 1;
        assert!(open_record(&new, 1, &altered, &key).is_err());
    }
    assert!(open_record(&new, 0, &new_rec, &key).is_err());
    let other = Header::new(Suite::FortressC, 4096, 1, [0x12; 32]).unwrap();
    assert!(open_record(&other, 1, &new_rec, &key).is_err());
    assert!(open_record(&old, 1, &new_rec, &key).is_err());
}

#[test]
fn commitment_depends_on_context_even_with_fixed_key() {
    let key = [0x33; 320];
    let msg = [0x44; 4096];
    let h = Header::new(Suite::FortressC, 4096, 2, [0x55; 32]).unwrap();
    let a = seal_record(&h, 0, &msg, &key).unwrap();
    let b = seal_record(&h, 1, &msg, &key).unwrap();
    assert_ne!(&a[4096 + 144..], &b[4096 + 144..]);
}
