//! Deterministic regressions. All keys and messages are disposable fixtures.
use softgreengrass::{open_record, seal_record, Header, Suite};

#[test]
fn record_tag_bit_mutations_and_invalid_lengths() {
    for s in 1..=9 {
        let suite = Suite::try_from(s).unwrap();
        let h = Header::new(suite, 4096, 1, [0x42; 32]).unwrap();
        let mut key = vec![0x23; h.record_key_bytes()];
        if suite.static_key_bytes().is_none() {
            let t = suite.tag_bytes();
            key[4096] = 0;
            key[4096 + t] = 0;
        }
        let plain = vec![0x91; 4096];
        let original = seal_record(&h, 1, &plain, &key).unwrap();
        assert_eq!(&open_record(&h, 1, &original, &key).unwrap()[..], &plain);
        for i in [0, suite.tag_bytes() / 2, suite.tag_bytes() - 1] {
            for bit in 0..8 {
                let mut changed = original.clone();
                changed[4096 + i] ^= 1 << bit;
                assert!(open_record(&h, 1, &changed, &key).is_err());
            }
        }
        for n in [0, 1, 4095, 4096, original.len() - 1] {
            assert!(open_record(&h, 1, &original[..n], &key).is_err());
        }
        assert!(open_record(&h, 2, &original, &key).is_err());
        assert!(open_record(&h, 1, &original, &key[..key.len() - 1]).is_err());
        let mut extended = original.clone();
        extended.push(0);
        assert!(open_record(&h, 1, &extended, &key).is_err());
    }
}

#[test]
fn every_header_bit_roundtrips_or_rejects() {
    for s in 1..=9 {
        let h = Header::new(Suite::try_from(s).unwrap(), 4096, 1, [0; 32]).unwrap();
        for byte in 0..64 {
            for bit in 0..8 {
                let mut changed = *h.bytes();
                changed[byte] ^= 1 << bit;
                if let Ok(parsed) = Header::parse(&changed) {
                    assert_eq!(parsed.bytes(), &changed);
                    assert_eq!(Header::parse(parsed.bytes()).unwrap(), parsed);
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use softgreengrass::multiverse::Geometry;
        let h = Geometry::new(4, 4096, 1, [0; 64]).unwrap();
        for byte in 0..96 {
            for bit in 0..8 {
                let mut changed = *h.bytes();
                changed[byte] ^= 1 << bit;
                if let Ok(parsed) = Geometry::parse(&changed) {
                    assert_eq!(parsed.bytes(), &changed);
                    assert_eq!(Geometry::parse(parsed.bytes()).unwrap(), parsed);
                }
            }
        }
    }
}
