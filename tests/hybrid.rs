#![cfg(unix)]
use softgreengrass::{container::*, hybrid, Header, Suite};
use std::fs;

#[test]
fn hybrid_roundtrip_and_tampering() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    hybrid::keygen(&p.join("sk"), &p.join("pk")).unwrap();
    hybrid::keygen(&p.join("wrong-sk"), &p.join("wrong-pk")).unwrap();
    let sk = fs::read(p.join("sk")).unwrap();
    let pk = fs::read(p.join("pk")).unwrap();
    let wrong = fs::read(p.join("wrong-sk")).unwrap();
    assert_eq!(pk.len(), 1608);
    assert_eq!(sk.len(), 104);
    for suite in [
        Suite::CoreSiv,
        Suite::CoreStream,
        Suite::Fortress2,
        Suite::Fortress3,
        Suite::FortressC,
        Suite::FortressSiv,
        Suite::FortressCSiv,
    ] {
        let h = Header::new(suite, 4096, 1, [7; 32]).unwrap();
        let size = suite.static_key_bytes().unwrap();
        let mut env = b"SGG4KEY1".to_vec();
        env.extend_from_slice(h.bytes());
        env.extend_from_slice(&vec![0x42; size]);
        let packet = hybrid::wrap(&env, &pk).unwrap();
        assert_eq!(packet.len(), 1736 + size + 16);
        assert_eq!(&hybrid::unwrap(&packet, &sk).unwrap()[..], &env);
        assert_ne!(packet, hybrid::wrap(&env, &pk).unwrap());
        assert!(hybrid::unwrap(&packet, &wrong).is_err());
        for offset in [0, 8, 32, 72, 136, 1704, 1736, packet.len() - 1] {
            let mut changed = packet.clone();
            changed[offset] ^= 1;
            assert!(hybrid::unwrap(&changed, &sk).is_err());
        }
        let mut changed = packet.clone();
        changed[1704..1736].fill(0);
        assert!(hybrid::unwrap(&changed, &sk).is_err());
        assert!(hybrid::unwrap(&packet[..packet.len() - 1], &sk).is_err());
        changed = packet.clone();
        changed.push(0);
        assert!(hybrid::unwrap(&changed, &sk).is_err());
        let mut bad_pk = pk.clone();
        bad_pk[1576..].fill(0);
        assert!(hybrid::wrap(&env, &bad_pk).is_err());
        bad_pk[8..1576].fill(0xff);
        assert!(hybrid::wrap(&env, &bad_pk).is_err());
    }
}

#[test]
fn file_transport_and_absolute_rejection() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let key = p.join("key");
    let object = p.join("object");
    let input = p.join("input");
    let pk = p.join("pk");
    let sk = p.join("sk");
    let packet = p.join("packet");
    let recovered = p.join("recovered");
    fs::write(&input, b"post-quantum transport").unwrap();
    hybrid::keygen(&sk, &pk).unwrap();
    seal_file(&input, &object, &key, Suite::FortressCSiv, 4096, None).unwrap();
    hybrid::wrap_file(&key, &pk, &packet).unwrap();
    hybrid::unwrap_file(&packet, &sk, &recovered).unwrap();
    assert_eq!(fs::read(&key).unwrap(), fs::read(&recovered).unwrap());
    open_file(&object, &p.join("out"), &recovered, None).unwrap();
    assert_eq!(fs::read(p.join("out")).unwrap(), b"post-quantum transport");
    assert!(hybrid::unwrap_file(&packet, &sk, &recovered).is_err());
    let otp = p.join("otp");
    prepare_absolute(&otp, Suite::Absolute255, 4096, 1, None).unwrap();
    assert!(hybrid::wrap_file(&otp, &pk, &p.join("bad")).is_err());
    assert!(hybrid::wrap(&fs::read(&otp).unwrap(), &fs::read(&pk).unwrap()).is_err());
    assert!(!p.join("bad").exists());
}
