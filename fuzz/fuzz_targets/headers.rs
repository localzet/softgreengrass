#![no_main]
use libfuzzer_sys::fuzz_target;
use softgreengrass::{multiverse::Geometry, Header, Suite};

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = Header::parse(data) {
        assert_eq!(h.bytes().as_slice(), data);
        assert!(h.object_bytes() >= 64);
        assert!(h.envelope_bytes() >= 72);
        assert_eq!(Header::parse(h.bytes()).unwrap(), h);
        let mut prefix = b"SGG4KEY1".to_vec();
        prefix.extend_from_slice(h.bytes());
        assert!(h.validate_envelope_prefix(&prefix, h.envelope_bytes()).is_ok());
        assert!(h.validate_envelope_prefix(&prefix, h.envelope_bytes() - 1).is_err());
    }
    if let Ok(h) = Geometry::parse(data) {
        assert_eq!(h.bytes().as_slice(), data);
        assert_eq!(h.object_bytes(), 96 + u64::from(h.slots()) * h.slot_bytes());
        assert_eq!(Geometry::parse(h.bytes()).unwrap(), h);
    }
    if data.len() >= 12 {
        let suite = Suite::try_from(u16::from_be_bytes([data[0], data[1]]));
        let b = u32::from_be_bytes(data[2..6].try_into().unwrap()) as usize;
        let n = u64::from_be_bytes([0, 0, data[6], data[7], data[8], data[9], data[10], data[11]]);
        if let Ok(suite) = suite {
            if let Ok(h) = Header::new(suite, b, n, [0; 32]) {
                assert_eq!(Header::parse(h.bytes()).unwrap(), h);
            }
        }
        let slots = u16::from_be_bytes([data[0], data[1]]);
        if let Ok(h) = Geometry::new(slots, b, n, [0; 64]) {
            assert_eq!(Geometry::parse(h.bytes()).unwrap(), h);
        }
    }
});
