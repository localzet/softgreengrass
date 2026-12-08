#![cfg(unix)]
use softgreengrass::{container::*, seal_record, signatures, version_guard as vg, Header, Suite};
use std::fs;

#[test]
fn signed_chain_rejects_replay_fork_and_mixed_records() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let series = [0x42; 32];
    let sk = p.join("sk");
    let pk = p.join("pk");
    let state = p.join("state");
    signatures::keygen(&sk, &pk).unwrap();
    vg::init(&state, &pk, series).unwrap();
    assert!(vg::init(&state, &pk, series).is_err());
    let make = |name: &str, data: &[u8]| {
        let input = p.join(format!("{name}.input"));
        let obj = p.join(format!("{name}.sgg"));
        let key = p.join(format!("{name}.key"));
        fs::write(&input, data).unwrap();
        seal_file(&input, &obj, &key, Suite::FortressCSiv, 4096, None).unwrap();
        (obj, key, p.join(format!("{name}.vg")))
    };
    let (o1, k1, m1) = make("one", b"first");
    let (o2, k2, m2) = make("two", b"second");
    let (fork, _, fm) = make("fork", b"fork");
    let (o3, _, m3) = make("three", b"third");
    assert_eq!(vg::sign(&o1, &sk, series, None, &m1).unwrap(), 1);
    assert_eq!(vg::sign(&o2, &sk, series, Some(&m1), &m2).unwrap(), 2);
    assert_eq!(vg::sign(&fork, &sk, series, Some(&m1), &fm).unwrap(), 2);
    assert_eq!(vg::sign(&o3, &sk, series, Some(&m2), &m3).unwrap(), 3);
    assert_eq!(fs::metadata(&m1).unwrap().len(), 5003);
    assert!(vg::accept(&state, &o2, &m2).is_err());
    assert!(vg::open(&state, &o1, &k1, &p.join("before")).is_err());
    assert_eq!(vg::accept(&state, &o1, &m1).unwrap(), 1);
    assert!(vg::accept(&state, &o1, &m1).is_err());

    // Deliberate laboratory reuse: substitute a valid record at the same
    // index with the same key and header. Legacy record authentication passes.
    let mut changed = fs::read(&o1).unwrap();
    let env = fs::read(&k1).unwrap();
    let h = Header::parse(&changed[..64]).unwrap();
    let mut plain = vec![0; 4096];
    plain[..5].copy_from_slice(b"mixed");
    let replacement = seal_record(&h, 1, &plain, &env[72..]).unwrap();
    let offset = 64 + 4096 + h.suite().tag_bytes();
    changed[offset..].copy_from_slice(&replacement);
    let mixed = p.join("mixed");
    fs::write(&mixed, changed).unwrap();
    open_file(&mixed, &p.join("legacy"), &k1, None).unwrap();
    assert_eq!(fs::read(p.join("legacy")).unwrap(), b"mixed");
    assert!(vg::open(&state, &mixed, &k1, &p.join("bad")).is_err());
    assert!(!p.join("bad").exists());
    assert!(vg::sign(&mixed, &sk, series, Some(&m1), &p.join("reuse")).is_err());

    assert_eq!(vg::open(&state, &o1, &k1, &p.join("out1")).unwrap(), 1);
    assert!(vg::accept(&state, &o3, &m3).is_err());
    assert_eq!(vg::accept(&state, &o2, &m2).unwrap(), 2);
    assert!(vg::accept(&state, &fork, &fm).is_err());
    assert!(vg::open(&state, &o1, &k1, &p.join("old")).is_err());
    assert!(!p.join("old").exists());
    assert!(vg::open(&state, &o2, &k1, &p.join("wrong")).is_err());
    assert_eq!(vg::open(&state, &o2, &k2, &p.join("out2")).unwrap(), 2);
    assert_eq!(fs::read(p.join("out2")).unwrap(), b"second");
    assert_eq!(vg::accept(&state, &o3, &m3).unwrap(), 3);
    fs::remove_file(state.join("head")).unwrap();
    assert!(vg::accept(&state, &o1, &m1).is_err());
}

#[test]
fn concurrent_successors_and_trusted_anchor() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let sk = p.join("sk");
    let pk = p.join("pk");
    let state = p.join("state");
    signatures::keygen(&sk, &pk).unwrap();
    let series = [0x33; 32];
    vg::init(&state, &pk, series).unwrap();
    let make = |name: &str| {
        let input = p.join(format!("{name}.input"));
        let obj = p.join(format!("{name}.sgg"));
        let key = p.join(format!("{name}.key"));
        let m = p.join(format!("{name}.vg"));
        fs::write(&input, name).unwrap();
        seal_file(&input, &obj, &key, Suite::CoreSiv, 4096, None).unwrap();
        (obj, key, m)
    };
    let (a, ka, ma) = make("a");
    let (b, kb, mb) = make("b");
    let wrong = p.join("wrong");
    vg::sign(&a, &sk, [0x22; 32], None, &wrong).unwrap();
    assert!(vg::accept(&state, &a, &wrong).is_err());
    vg::sign(&a, &sk, series, None, &ma).unwrap();
    vg::sign(&b, &sk, series, None, &mb).unwrap();
    let bad = p.join("bad");
    let mut bytes = fs::read(&ma).unwrap();
    bytes[300] ^= 1;
    fs::write(&bad, bytes).unwrap();
    assert!(vg::accept(&state, &a, &bad).is_err());
    assert!(vg::accept(&state, &b, &ma).is_err());
    let results = std::thread::scope(|s| {
        let x = s.spawn(|| vg::accept(&state, &a, &ma).is_ok());
        let y = s.spawn(|| vg::accept(&state, &b, &mb).is_ok());
        [x.join().unwrap(), y.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|&&v| v).count(), 1);
    let (obj, key) = if results[0] { (&a, &ka) } else { (&b, &kb) };
    assert_eq!(vg::open(&state, obj, key, &p.join("winner")).unwrap(), 1);
    let otp = p.join("otp");
    let otp_obj = p.join("otp.sgg");
    let registry = p.join("otp-registry");
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
    prepare_absolute(&otp, Suite::Absolute255, 4096, 1, None).unwrap();
    seal_prepared(&p.join("a.input"), &otp_obj, &otp, &registry).unwrap();
    assert!(vg::sign(&otp_obj, &sk, series, None, &p.join("otp.vg")).is_err());
}

#[test]
fn cli_guard_workflow_and_wrong_authority() {
    use std::process::Command;

    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let series = "42".repeat(32);
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sgg4"))
            .current_dir(p)
            .args(args)
            .output()
            .unwrap()
    };
    fs::write(p.join("input"), b"version guard").unwrap();
    assert!(run(&[
        "seal",
        "input",
        "object",
        "--suite",
        "core-siv",
        "--key",
        "key",
        "--block",
        "4096",
    ])
    .status
    .success());
    signatures::keygen(&p.join("sk"), &p.join("pk")).unwrap();
    signatures::keygen(&p.join("other.sk"), &p.join("other.pk")).unwrap();
    let init = [
        "vg-init", "--state", "guard", "--public", "pk", "--series", &series,
    ];
    assert!(!run(&init).status.success());
    assert!(!p.join("guard").exists());
    let mut trusted = init.to_vec();
    trusted.push("--trusted-anchor");
    assert!(run(&trusted).status.success());
    assert_eq!(vg::current(&p.join("guard")).unwrap(), 0);
    vg::sign(
        &p.join("object"),
        &p.join("other.sk"),
        [0x42; 32],
        None,
        &p.join("wrong.vg"),
    )
    .unwrap();
    assert!(vg::accept(&p.join("guard"), &p.join("object"), &p.join("wrong.vg")).is_err());
    let result = run(&[
        "vg-sign",
        "object",
        "--secret",
        "sk",
        "--series",
        &series,
        "--manifest",
        "manifest",
    ]);
    assert!(result.status.success(), "{result:?}");
    let result = run(&[
        "vg-accept", "object", "--state", "guard", "--manifest", "manifest",
    ]);
    assert!(result.status.success(), "{result:?}");
    let result = run(&["vg-status", "--state", "guard"]);
    assert!(result.status.success());
    assert_eq!(result.stdout, b"revision=1\n");
    let result = run(&["vg-open", "object", "out", "--state", "guard", "--key", "key"]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(p.join("out")).unwrap(), b"version guard");
}
