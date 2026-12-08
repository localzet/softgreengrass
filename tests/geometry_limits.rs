use softgreengrass::{Header, Suite};

#[test]
fn sgg4_geometry_at_all_public_extrema() {
    for s in 1u16..=9 {
        let suite = Suite::try_from(s).unwrap();
        for b in [4096, 65536, 1048576] {
            for n in [1, (1 << 20) - 1] {
                let h = Header::new(suite, b, n, [0; 32]).unwrap();
                assert_eq!(Header::parse(h.bytes()).unwrap(), h);
                let object = 64u128 + u128::from(n + 1) * (b + suite.tag_bytes()) as u128;
                let key = 72u128
                    + match suite.static_key_bytes() {
                        Some(k) => k as u128,
                        None => u128::from(n + 1) * (b + 2 * suite.tag_bytes()) as u128,
                    };
                assert_eq!(u128::from(h.object_bytes()), object);
                assert_eq!(u128::from(h.envelope_bytes()), key);
                assert!(object < (1u128 << 41));
                assert!(key < (1u128 << 41));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn sgg3_geometry_at_all_public_extrema() {
    use softgreengrass::multiverse::Geometry;
    for slots in 1u16..=16 {
        for exponent in 12..=22 {
            let b = 1usize << exponent;
            for n in [1, 1 << 20] {
                let h = Geometry::new(slots, b, n, [0; 64]).unwrap();
                assert_eq!(Geometry::parse(h.bytes()).unwrap(), h);
                let slot = 320u128 + u128::from(n) * (b + 128) as u128;
                let object = 96u128 + u128::from(slots) * slot;
                assert_eq!(u128::from(h.slot_bytes()), slot);
                assert_eq!(u128::from(h.object_bytes()), object);
                assert!(object < (1u128 << 47));
            }
        }
    }
}
