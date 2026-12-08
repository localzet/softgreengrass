#![cfg(unix)]
use softgreengrass::multiverse::{self, Geometry};
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn interpretations_context_and_local_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let sources = [p.join("a"), p.join("b")];
    let roots = [p.join("a.key"), p.join("b.key")];
    let object = p.join("object");
    let payload = vec![0x73; 4103];
    fs::write(&sources[0], &payload).unwrap();
    fs::write(&sources[1], b"").unwrap();
    let h = multiverse::seal(&sources, &roots, &object, "caf\u{65}\u{301}", 4, 4096, 2).unwrap();
    assert_eq!(h, multiverse::inspect(&object).unwrap());
    assert_eq!(h.object_bytes(), 96 + 4 * (320 + 2 * (4096 + 128)));
    for root in &roots {
        assert_eq!(fs::metadata(root).unwrap().len(), 128);
        assert_eq!(fs::metadata(root).unwrap().permissions().mode() & 0o077, 0);
    }
    for (i, root) in roots.iter().enumerate() {
        let out = p.join(format!("out-{i}"));
        multiverse::open(&object, root, &out, "caf\u{e9}").unwrap();
        assert_eq!(
            fs::read(&out).unwrap(),
            if i == 0 { &payload[..] } else { b"" }
        );
        assert!(multiverse::open(&object, root, &out, "caf\u{e9}").is_err());
        assert!(multiverse::verify(&object, root, "wrong context").is_err());
    }
    let original = fs::read(&object).unwrap();
    // Exactly one slot per root. Corruption of the selected slot's final
    // padding tag fails even for the empty interpretation.
    for i in 0..h.slots() {
        let mut altered = original.clone();
        let last = (96 + (u64::from(i) + 1) * h.slot_bytes() - 1) as usize;
        altered[last] ^= 1;
        fs::write(&object, &altered).unwrap();
        let a = multiverse::verify(&object, &roots[0], "caf\u{e9}").is_ok();
        let b = multiverse::verify(&object, &roots[1], "caf\u{e9}").is_ok();
        assert!(a || b);
        if !a || !b {
            let root = if !a { &roots[0] } else { &roots[1] };
            let out = p.join("bad-out");
            assert!(multiverse::open(&object, root, &out, "caf\u{e9}").is_err());
            assert!(!out.exists());
        }
    }
    fs::write(&object, &original).unwrap();
    let mut altered = original.clone();
    altered.push(0);
    fs::write(&object, &altered).unwrap();
    assert!(multiverse::inspect(&object).is_err());
    fs::write(&object, &original[..original.len() - 1]).unwrap();
    assert!(multiverse::verify(&object, &roots[0], "caf\u{e9}").is_err());
}

#[test]
fn geometry_and_all_cover() {
    let h = Geometry::new(16, 1 << 22, 1 << 20, [0; 64]).unwrap();
    assert_eq!(
        h.object_bytes(),
        96 + 16 * (320 + (1u64 << 20) * ((1 << 22) + 128))
    );
    for (slots, b, n) in [(0, 4096, 1), (17, 4096, 1), (1, 4097, 1), (1, 4096, 0)] {
        assert!(Geometry::new(slots, b, n, [0; 64]).is_err());
    }
    for i in [0, 8, 10, 14, 92] {
        let mut raw = *h.bytes();
        raw[i] ^= 1;
        assert!(Geometry::parse(&raw).is_err());
    }
    let d = tempfile::tempdir().unwrap();
    let object = d.path().join("cover");
    let root = d.path().join("key");
    multiverse::seal(&[], &[], &object, "", 1, 4096, 1).unwrap();
    fs::write(&root, [0; 128]).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(multiverse::verify(&object, &root, "").is_err());
    assert!(multiverse::seal(&[], &[], &object, "", 1, 4096, 1).is_err());
}

#[test]
fn cli_maximum_record_size() {
    use std::process::Command;

    let d = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sgg4"))
            .current_dir(d.path())
            .args(args)
            .output()
            .unwrap()
    };
    fs::write(d.path().join("input"), b"large record").unwrap();
    let result = run(&[
        "mv-seal",
        "object",
        "--source",
        "input",
        "--key",
        "key",
        "--slots",
        "1",
        "--block",
        "4194304",
        "--blocks",
        "1",
        "--context",
        "public",
    ]);
    assert!(result.status.success(), "{result:?}");
    let result = run(&[
        "mv-open",
        "object",
        "out",
        "--key",
        "key",
        "--context",
        "public",
    ]);
    assert!(result.status.success(), "{result:?}");
    assert_eq!(fs::read(d.path().join("out")).unwrap(), b"large record");
    let result = run(&["mv-inspect", "object"]);
    assert!(result.status.success(), "{result:?}");
    assert!(String::from_utf8_lossy(&result.stdout).contains("authenticated=false"));
}
