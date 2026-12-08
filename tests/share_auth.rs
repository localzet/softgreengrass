#![cfg(unix)]
use softgreengrass::{container::prepare_absolute, threshold, Suite};
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn authenticated_recovery_and_burn_on_failure() {
    for suite in [Suite::Absolute255, Suite::Absolute521] {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let key = p.join("original");
        prepare_absolute(&key, suite, 4096, 1, None).unwrap();
        let shares: Vec<_> = (0..3).map(|i| p.join(format!("share-{i}"))).collect();
        threshold::split(&key, &shares, 2, None).unwrap();
        let registry = p.join("ledger");
        fs::create_dir(&registry).unwrap();
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
        let selected = [shares[2].clone(), shares[0].clone()];
        for attack in 0..4 {
            let tags = p.join(format!("tags-{attack}"));
            let verifier = p.join(format!("verifier-{attack}"));
            let out = p.join(format!("out-{attack}"));
            threshold::auth::issue(&shares, &tags, &verifier, None).unwrap();
            assert_eq!(fs::metadata(&tags).unwrap().len(), 160 + 3 * 66);
            assert_eq!(fs::metadata(&verifier).unwrap().len(), 160 + 3 * 132);
            let original = fs::read(&shares[0]).unwrap();
            let original_tags = fs::read(&tags).unwrap();
            if attack == 1 {
                let mut changed = original.clone();
                changed[112 + 4096] ^= 1;
                fs::write(&shares[0], changed).unwrap();
            } else if attack == 2 {
                let mut changed = original_tags.clone();
                changed[160 + 65] ^= 1;
                fs::write(&tags, changed).unwrap();
            } else if attack == 3 {
                let mut changed = original.clone();
                changed[72] ^= 1;
                fs::write(&shares[0], changed).unwrap();
            }
            let result = threshold::auth::recover(&selected, &tags, &verifier, &registry, &out);
            if attack == 0 {
                assert!(result.is_ok());
                assert_eq!(fs::read(&out).unwrap(), fs::read(&key).unwrap());
            } else {
                assert!(result.is_err());
                assert!(!out.exists());
            }
            fs::write(&shares[0], original).unwrap();
            fs::write(&tags, original_tags).unwrap();
            let retry = p.join(format!("retry-{attack}"));
            assert!(
                threshold::auth::recover(&selected, &tags, &verifier, &registry, &retry).is_err()
            );
            assert!(!retry.exists());
        }
    }
}

#[test]
fn external_entropy_and_concurrent_single_attempt() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let key = p.join("original");
    prepare_absolute(&key, Suite::Absolute255, 4096, 1, None).unwrap();
    let shares = [p.join("a"), p.join("b")];
    threshold::split(&key, &shares, 2, None).unwrap();
    let entropy = p.join("entropy");
    // Public fixture only; not a genuine uniform entropy sample.
    fs::write(&entropy, [0x23; 4 * 66]).unwrap();
    fs::set_permissions(&entropy, fs::Permissions::from_mode(0o600)).unwrap();
    let tags = p.join("tags");
    let verifier = p.join("verifier");
    threshold::auth::issue(&shares, &tags, &verifier, Some(&entropy)).unwrap();
    assert_eq!(fs::read(&verifier).unwrap()[152], 0);
    let ledger = p.join("ledger");
    fs::create_dir(&ledger).unwrap();
    fs::set_permissions(&ledger, fs::Permissions::from_mode(0o700)).unwrap();
    let a = p.join("out-a");
    let b = p.join("out-b");
    let outcomes = std::thread::scope(|s| {
        let x =
            s.spawn(|| threshold::auth::recover(&shares, &tags, &verifier, &ledger, &a).is_ok());
        let y =
            s.spawn(|| threshold::auth::recover(&shares, &tags, &verifier, &ledger, &b).is_ok());
        [x.join().unwrap(), y.join().unwrap()]
    });
    assert_eq!(outcomes.iter().filter(|&&v| v).count(), 1);
    let output = if outcomes[0] { a } else { b };
    assert_eq!(fs::read(output).unwrap(), fs::read(key).unwrap());
}
