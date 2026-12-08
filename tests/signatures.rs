#![cfg(unix)]
use softgreengrass::{container::*, hybrid, signatures, Suite};
use std::fs;

#[test]
fn signed_transfer_rejects_substitutions() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let input = p.join("input");
    let object = p.join("object");
    let key = p.join("key");
    let packet = p.join("packet");
    let sig = p.join("signature");
    let sk = p.join("sender.sk");
    let pk = p.join("sender.pk");
    let rsk = p.join("recipient.sk");
    let rpk = p.join("recipient.pk");
    let out = p.join("out.key");
    fs::write(&input, b"signed transfer").unwrap();
    seal_file(&input, &object, &key, Suite::FortressCSiv, 4096, None).unwrap();
    hybrid::keygen(&rsk, &rpk).unwrap();
    hybrid::wrap_file(&key, &rpk, &packet).unwrap();
    signatures::keygen(&sk, &pk).unwrap();
    signatures::sign(&object, &packet, &sk, &sig).unwrap();
    assert_eq!(fs::metadata(&pk).unwrap().len(), 2600);
    assert_eq!(fs::metadata(&sk).unwrap().len(), 40);
    assert_eq!(fs::metadata(&sig).unwrap().len(), 4635);
    signatures::verify(&object, &packet, &sig, &pk).unwrap();
    let direct = p.join("direct");
    signatures::open_signed(&object, &packet, &sig, &pk, &rsk, &direct).unwrap();
    assert_eq!(fs::read(&direct).unwrap(), b"signed transfer");
    assert!(signatures::open_signed(&object, &packet, &sig, &pk, &rsk, &direct).is_err());
    signatures::unwrap_signed(&object, &packet, &sig, &pk, &rsk, &out).unwrap();
    assert_eq!(fs::read(&key).unwrap(), fs::read(&out).unwrap());
    open_file(&object, &p.join("plaintext"), &out, None).unwrap();
    assert_eq!(fs::read(p.join("plaintext")).unwrap(), b"signed transfer");
    assert!(signatures::unwrap_signed(&object, &packet, &sig, &pk, &rsk, &out).is_err());
    let bad_out = p.join("bad-out");
    let other_pk = p.join("other.pk");
    signatures::keygen(&p.join("other.sk"), &other_pk).unwrap();
    assert!(signatures::verify(&object, &packet, &sig, &other_pk).is_err());
    for path in [&object, &packet, &sig] {
        let original = fs::read(path).unwrap();
        let mut bad = original.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        fs::write(path, &bad).unwrap();
        assert!(signatures::verify(&object, &packet, &sig, &pk).is_err());
        assert!(signatures::unwrap_signed(&object, &packet, &sig, &pk, &rsk, &bad_out).is_err());
        assert!(!bad_out.exists());
        assert!(signatures::open_signed(&object, &packet, &sig, &pk, &rsk, &bad_out).is_err());
        assert!(!bad_out.exists());
        fs::write(path, &original).unwrap();
    }
    let alternate = p.join("alternate.pq");
    hybrid::wrap_file(&key, &rpk, &alternate).unwrap();
    assert!(signatures::verify(&object, &alternate, &sig, &pk).is_err());
    let other_object = p.join("other.sgg");
    seal_file(
        &input,
        &other_object,
        &p.join("other.key"),
        Suite::FortressCSiv,
        4096,
        None,
    )
    .unwrap();
    assert!(signatures::sign(&other_object, &packet, &sk, &p.join("bad.sig")).is_err());
    assert!(!p.join("bad.sig").exists());
    // Replay is intentionally not prevented by detached authentication.
    signatures::verify(&object, &packet, &sig, &pk).unwrap();
}
