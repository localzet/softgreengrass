#![no_main]
use libfuzzer_sys::fuzz_target;
use softgreengrass::{open_record, seal_record, Header, Suite};

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let h = Header::new(Suite::try_from(u16::from(data[0] % 9 + 1)).unwrap(), 4096, 2, [data[1]; 32]).unwrap();
    let j = u64::from(data[2] % 3);
    let mut key = vec![data[3]; h.record_key_bytes()];
    let tail = &data[5..];
    let mut plain = vec![0; 4096];
    for (i, &v) in tail.iter().enumerate() {
        plain[i % 4096] ^= v;
    }
    if h.suite().static_key_bytes().is_none() {
        let t = h.suite().tag_bytes();
        key[4096] &= if t == 66 { 1 } else { 127 };
        key[4096 + t] &= if t == 66 { 1 } else { 127 };
        // Guarantee canonical elements (including zero). Do not assert
        // ciphertext mutation rejection for a=0 or other weak field keys.
        key[4096 + t - 1] &= 0x7f;
        key[4096 + 2 * t - 1] &= 0x7f;
    }
    let mut record = seal_record(&h, j, &plain, &key).unwrap();
    assert_eq!(&open_record(&h, j, &record, &key).unwrap()[..], &plain);
    let tag_offset = 4096 + usize::from(data[4]) % h.suite().tag_bytes();
    record[tag_offset] ^= 1;
    assert!(open_record(&h, j, &record, &key).is_err());
    record[tag_offset] ^= 1;
    assert!(open_record(&h, j, &record[..record.len() - 1], &key).is_err());
    assert!(open_record(&h, 3, &record, &key).is_err());
    // Arbitrary attacker record/key: acceptance is not forbidden in general.
    let _ = open_record(&h, j, tail, &key);
    let _ = open_record(&h, j, &record, tail);
});
