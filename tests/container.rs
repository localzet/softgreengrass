#![cfg(unix)]
use softgreengrass::{container::*, Suite};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
};
#[test]
fn all_profiles_and_fail_closed() {
    for s in 1..=8 {
        let suite = Suite::try_from(s).unwrap();
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("input");
        let dst = d.path().join("sealed");
        let key = d.path().join("key");
        let out = d.path().join("out");
        let payload: Vec<u8> = (0..5001).map(|i| (i % 251) as u8).collect();
        fs::write(&src, &payload).unwrap();
        if suite.static_key_bytes().is_some() {
            seal_file(&src, &dst, &key, suite, 4096, None).unwrap();
        } else {
            let reg = d.path().join("ledger");
            fs::create_dir(&reg).unwrap();
            fs::set_permissions(&reg, fs::Permissions::from_mode(0o700)).unwrap();
            prepare_absolute(&key, suite, 4096, 2, None).unwrap();
            seal_prepared(&src, &dst, &key, &reg).unwrap();
            assert!(seal_prepared(&src, &d.path().join("reuse"), &key, &reg).is_err());
        }
        assert!(verify_file(&dst, &key, Some(suite)).is_ok());
        open_file(&dst, &out, &key, Some(suite)).unwrap();
        assert_eq!(fs::read(&out).unwrap(), payload);
        assert!(open_file(&dst, &out, &key, None).is_err());
        let mut data = fs::read(&dst).unwrap();
        *data.last_mut().unwrap() ^= 1;
        fs::write(&dst, data).unwrap();
        let bad = d.path().join("bad");
        assert!(open_file(&dst, &bad, &key, None).is_err());
        assert!(!bad.exists());
        let link = d.path().join("link");
        symlink(&key, &link).unwrap();
        assert!(verify_file(&dst, &link, None).is_err());
    }
}
#[test]
fn otp_registry_race() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("input");
    let key = d.path().join("key");
    let reg = d.path().join("ledger");
    fs::write(&src, b"x").unwrap();
    fs::create_dir(&reg).unwrap();
    fs::set_permissions(&reg, fs::Permissions::from_mode(0o700)).unwrap();
    prepare_absolute(&key, Suite::Absolute255, 4096, 1, None).unwrap();
    let a = d.path().join("a");
    let b = d.path().join("b");
    let results = std::thread::scope(|s| {
        let x = s.spawn(|| seal_prepared(&src, &a, &key, &reg).is_ok());
        let y = s.spawn(|| seal_prepared(&src, &b, &key, &reg).is_ok());
        [x.join().unwrap(), y.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|&&v| v).count(), 1);
}
