#![cfg(unix)]
use std::{fs, process::Command};
#[test]
fn cli_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("input"), b"SGG4 CLI").unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sgg4"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap()
    };
    let s = run(&[
        "seal",
        "input",
        "object",
        "--suite",
        "fortress-3",
        "--key",
        "key",
        "--block",
        "4096",
    ]);
    assert!(s.status.success(), "{:?}", s);
    assert!(
        run(&["verify", "object", "--key", "key", "--suite", "fortress-3"])
            .status
            .success()
    );
    assert!(
        !run(&["verify", "object", "--key", "key", "--suite", "core-siv"])
            .status
            .success()
    );
    assert!(run(&["open", "object", "out", "--key", "key"])
        .status
        .success());
    assert_eq!(fs::read(dir.path().join("out")).unwrap(), b"SGG4 CLI");
    assert!(!run(&["open", "object", "out", "--key", "key"])
        .status
        .success());
    assert!(!run(&[
        "prepare-absolute",
        "--suite",
        "absolute-521",
        "--key",
        "otp",
        "--blocks",
        "1"
    ])
    .status
    .success());
}
