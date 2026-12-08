#![no_main]
use libfuzzer_sys::fuzz_target;
use softgreengrass::{hybrid, Header, Suite};
use std::{fs, sync::OnceLock};

struct Fixture {
    secret: Vec<u8>,
    public: Vec<u8>,
    packet: Vec<u8>,
    envelope: Vec<u8>,
}

// Disposable generated fixture, not user data. One keypair per process.
// Fuzzer input selects a mutation of this valid packet, or a raw input.
static FIXTURE: OnceLock<Fixture> = OnceLock::new();
fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let sk = tmp.path().join("sk");
        let pk = tmp.path().join("pk");
        hybrid::keygen(&sk, &pk).unwrap();
        let secret = fs::read(sk).unwrap();
        let public = fs::read(pk).unwrap();
        let h = Header::new(Suite::FortressCSiv, 4096, 1, [9; 32]).unwrap();
        let mut envelope = b"SGG4KEY1".to_vec();
        envelope.extend_from_slice(h.bytes());
        envelope.extend_from_slice(&[0x42; 288]);
        let packet = hybrid::wrap(&envelope, &public).unwrap();
        assert_eq!(&hybrid::unwrap(&packet, &secret).unwrap()[..], &envelope);
        Fixture { secret, public, packet, envelope }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let _ = hybrid::unwrap(data, &f.secret);
    let _ = hybrid::unwrap(&f.packet, data);
    // Wrapping arbitrary public-key encoding must not panic.
    let _ = hybrid::wrap(&f.envelope, data);
    if data.len() >= 3 {
        let mut packet = f.packet.clone();
        let index = usize::from(u16::from_be_bytes([data[0], data[1]])) % packet.len();
        packet[index] ^= 1 << (data[2] % 8);
        assert!(hybrid::unwrap(&packet, &f.secret).is_err());
    }
    if data.len() >= 5 {
        let mut public = f.public.clone();
        let index = usize::from(u16::from_be_bytes([data[3], data[4]])) % public.len();
        public[index] ^= 1;
        // A different valid recipient public key may legitimately wrap.
        let _ = hybrid::wrap(&f.envelope, &public);
    }
});
