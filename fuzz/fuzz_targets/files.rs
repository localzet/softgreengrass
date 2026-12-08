#![no_main]
use libfuzzer_sys::fuzz_target;
use softgreengrass::{
    container, hybrid, multiverse, signatures, threshold, version_guard, Suite,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::OnceLock,
};

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();
fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::write(p.join("input"), b"public laboratory fixture").unwrap();
        container::seal_file(
            &p.join("input"),
            &p.join("object"),
            &p.join("key"),
            Suite::CoreSiv,
            4096,
            None,
        )
        .unwrap();
        hybrid::keygen(&p.join("rsk"), &p.join("rpk")).unwrap();
        hybrid::wrap_file(&p.join("key"), &p.join("rpk"), &p.join("packet")).unwrap();
        signatures::keygen(&p.join("ssk"), &p.join("spk")).unwrap();
        signatures::sign(
            &p.join("object"),
            &p.join("packet"),
            &p.join("ssk"),
            &p.join("sig"),
        )
        .unwrap();
        version_guard::init(&p.join("guard"), &p.join("spk"), [1; 32]).unwrap();
        version_guard::sign(&p.join("object"), &p.join("ssk"), [1; 32], None, &p.join("vg")).unwrap();
        version_guard::accept(&p.join("guard"), &p.join("object"), &p.join("vg")).unwrap();
        multiverse::seal(
            &[p.join("input")],
            &[p.join("mvkey")],
            &p.join("mv"),
            "public",
            1,
            4096,
            1,
        )
        .unwrap();
        container::prepare_absolute(&p.join("otp"), Suite::Absolute255, 4096, 1, None).unwrap();
        let shares = [p.join("share1"), p.join("share2")];
        threshold::split(&p.join("otp"), &shares, 2, None).unwrap();
        threshold::auth::issue(&shares, &p.join("tags"), &p.join("verifier"), None).unwrap();
        Fixture { dir }
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let p = fixture().path();
    let tmp = tempfile::tempdir().unwrap();
    let changed = tmp.path().join("changed");
    let out = tmp.path().join("out");
    let target = data[0] % 8;
    let names = ["object", "key", "sig", "packet", "object", "mv", "share1", "tags"];
    let mut bytes = fs::read(p.join(names[usize::from(target)])).unwrap();
    if data[1] & 1 == 0 {
        let i = usize::from(u16::from_be_bytes([data[2], data[3]])) % bytes.len();
        bytes[i] ^= 1 << (data[1] % 8);
    } else {
        bytes = data[4..].to_vec();
    }
    fs::write(&changed, &bytes).unwrap();
    fs::set_permissions(&changed, fs::Permissions::from_mode(0o600)).unwrap();
    let result = match target {
        0 => container::open_file(&changed, &out, &p.join("key"), None).map(|_| ()),
        1 => container::open_file(&p.join("object"), &out, &changed, None).map(|_| ()),
        2 => signatures::unwrap_signed(
            &p.join("object"), &p.join("packet"), &changed, &p.join("spk"), &p.join("rsk"), &out,
        ),
        3 => signatures::unwrap_signed(
            &p.join("object"), &changed, &p.join("sig"), &p.join("spk"), &p.join("rsk"), &out,
        ),
        4 => version_guard::open(&p.join("guard"), &changed, &p.join("key"), &out).map(|_| ()),
        5 => multiverse::open(&changed, &p.join("mvkey"), &out, "public"),
        6 | 7 => {
            // Independent disposable verifier-state simulation per iteration,
            // not a real-world recommendation to reset a consumed registry.
            let ledger = tmp.path().join("ledger");
            fs::create_dir(&ledger).unwrap();
            fs::set_permissions(&ledger, fs::Permissions::from_mode(0o700)).unwrap();
            let first = if target == 6 { changed.clone() } else { p.join("share1") };
            let tags = if target == 7 { changed.clone() } else { p.join("tags") };
            threshold::auth::recover(
                &[first, p.join("share2")], &tags, &p.join("verifier"), &ledger, &out,
            ).map(|_| ())
        }
        _ => unreachable!(),
    };
    if result.is_err() {
        assert!(!out.exists());
    } else {
        // If a mutation happens to encode the original/another valid input,
        // enforce output integrity rather than asserting all mutations fail.
        let expected = match target {
            2 | 3 => p.join("key"),
            6 | 7 => p.join("otp"),
            _ => p.join("input"),
        };
        assert_eq!(fs::read(out).unwrap(), fs::read(expected).unwrap());
    }
});
