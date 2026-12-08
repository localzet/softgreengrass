#![cfg(unix)]
use softgreengrass::{container::*, threshold, Suite};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

fn secret(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn absolute_threshold_roundtrip_and_rejection() {
    for suite in [Suite::Absolute255, Suite::Absolute521] {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let key = p.join("original.key");
        let entropy = p.join("coefficients");
        let h = prepare_absolute(&key, suite, 4096, 2, None).unwrap();
        let original = fs::read(&key).unwrap();
        // Disposable deterministic entropy fixture, NOT information-theoretic.
        let coeff = vec![0x53; (original.len() - 72) * 2];
        secret(&entropy, &coeff);
        let shares: Vec<_> = (1..=5).map(|i| p.join(format!("share-{i}"))).collect();
        let set = threshold::split(&key, &shares, 3, Some(&entropy)).unwrap();
        assert_eq!(set.header(), &h);
        assert_eq!(set.threshold(), 3);
        assert_eq!(set.count(), 5);
        assert!(!set.demo());
        for path in &shares {
            assert_eq!(fs::metadata(path).unwrap().len(), h.envelope_bytes() + 40);
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        }
        for a in 0..5 {
            for b in a + 1..5 {
                for c in b + 1..5 {
                    let recovered = p.join(format!("key-{a}-{b}-{c}"));
                    threshold::recover_trusted(
                        &[shares[a].clone(), shares[b].clone(), shares[c].clone()],
                        &recovered,
                    )
                    .unwrap();
                    assert_eq!(fs::read(&recovered).unwrap(), original);
                }
            }
        }
        let out = p.join("reject");
        assert!(threshold::recover_trusted(&shares[..2], &out).is_err());
        assert!(threshold::recover_trusted(&shares, &out).is_err());
        assert!(threshold::recover_trusted(
            &[shares[0].clone(), shares[0].clone(), shares[2].clone()],
            &out,
        )
        .is_err());
        let bad = p.join("bad-share");
        let mut bytes = fs::read(&shares[0]).unwrap();
        bytes[72] ^= 1;
        secret(&bad, &bytes);
        assert!(threshold::recover_trusted(
            &[bad.clone(), shares[1].clone(), shares[2].clone()],
            &out,
        )
        .is_err());
        bytes = fs::read(&shares[0]).unwrap();
        bytes.pop();
        secret(&bad, &bytes);
        assert!(threshold::recover_trusted(
            &[bad.clone(), shares[1].clone(), shares[2].clone()],
            &out,
        )
        .is_err());
        assert!(!out.exists());
        let input = p.join("input");
        let object = p.join("object");
        let ledger = p.join("ledger");
        fs::create_dir(&ledger).unwrap();
        fs::set_permissions(&ledger, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&input, b"threshold test").unwrap();
        let recovered = p.join("key-0-1-2");
        seal_prepared(&input, &object, &recovered, &ledger).unwrap();
        open_file(&object, &out, &p.join("key-2-3-4"), Some(suite)).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"threshold test");
        assert!(seal_prepared(&input, &p.join("second"), &key, &ledger).is_err());
    }
}

#[test]
fn malformed_entropy_and_untrusted_share_counterexample() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let key = p.join("key");
    prepare_absolute(&key, Suite::Absolute255, 4096, 1, None).unwrap();
    let shares = [p.join("a"), p.join("b")];
    let entropy = p.join("entropy");
    secret(&entropy, b"too short");
    assert!(threshold::split(&key, &shares, 2, Some(&entropy)).is_err());
    assert!(shares.iter().all(|p| !p.exists()));
    assert!(threshold::split(&key, &shares, 1, None).is_err());
    assert!(threshold::split(&key, &[shares[0].clone(), shares[0].clone()], 2, None).is_err());
    let set = threshold::split(&key, &shares, 2, None).unwrap();
    assert!(set.demo());
    assert!(threshold::split(&key, &shares, 2, None).is_err());
    // Changing a share's pad byte is structurally valid. Do not claim integrity.
    let mut a = fs::read(&shares[0]).unwrap();
    a[112] ^= 1;
    secret(&shares[0], &a);
    let recovered = p.join("recovered");
    threshold::recover_trusted(&shares, &recovered).unwrap();
    let original = fs::read(&key).unwrap();
    let changed = fs::read(&recovered).unwrap();
    assert_ne!(original[72], changed[72]);
    assert_eq!(&original[73..], &changed[73..]);
    assert!(threshold::recover_trusted(&shares, &recovered).is_err());
}
