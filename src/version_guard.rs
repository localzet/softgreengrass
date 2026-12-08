//! Signed computational snapshots with a trusted local monotonic head.
//! The state directory and signer must be trusted and protected from rollback.
use crate::{
    container::{absent, eof, exact, invalid, open_data, parent, regular, staged},
    signatures::{bounded, public_bytes, signing_key, verifying_key},
    Header,
};
use ml_dsa::{MlDsa87, Signature, Signer, Verifier};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use tempfile::NamedTempFile;

const MAGIC: &[u8; 8] = b"SGG4VGM1";
const STATE: &[u8; 8] = b"SGG4VGS1";
const DOMAIN: &[u8] = b"SGG4/VERSION-GUARD/v1\0";
const BODY: usize = 376;
const MANIFEST: usize = BODY + 4627;
const ANCHOR: usize = 2640;

struct HashReader<R> {
    inner: R,
    a: Sha512,
    b: Sha3_512,
}
impl<R: Read> HashReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            a: Sha512::new(),
            b: Sha3_512::new(),
        }
    }

    fn finish(self) -> [u8; 128] {
        let mut d = [0; 128];
        d[..64].copy_from_slice(&self.a.finalize());
        d[64..].copy_from_slice(&self.b.finalize());
        d
    }
}
impl<R: Read> Read for HashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.a.update(&buf[..n]);
        self.b.update(&buf[..n]);
        Ok(n)
    }
}

fn digest(bytes: &[u8]) -> [u8; 128] {
    let mut d = [0; 128];
    d[..64].copy_from_slice(&Sha512::digest(bytes));
    d[64..].copy_from_slice(&Sha3_512::digest(bytes));
    d
}

fn transcript(pk: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(pk);
    m.extend_from_slice(body);
    m
}

fn snapshot(path: &Path) -> io::Result<(Header, [u8; 128])> {
    let f = regular(path, false)?;
    let len = f.metadata()?.len();
    let mut r = HashReader::new(f);
    let h = Header::parse(&exact(&mut r, 64)?).map_err(|_| invalid())?;
    if h.suite().static_key_bytes().is_none() || len != h.object_bytes() {
        return Err(invalid());
    }
    let mut buf = vec![0; 65536];
    let mut left = len - 64;
    while left != 0 {
        let n = left.min(buf.len() as u64) as usize;
        r.read_exact(&mut buf[..n])?;
        left -= n as u64;
    }
    eof(&mut r)?;
    Ok((h, r.finish()))
}

fn validate_manifest(m: &[u8], pk: &[u8], series: &[u8]) -> io::Result<Header> {
    if m.len() != MANIFEST || &m[..8] != MAGIC || &m[8..40] != series {
        return Err(invalid());
    }
    let revision = revision(m);
    if revision == 0 || (revision == 1) != (m[48..176] == [0; 128]) {
        return Err(invalid());
    }
    let h = Header::parse(&m[184..248]).map_err(|_| invalid())?;
    if h.suite().static_key_bytes().is_none() || m[176..184] != h.object_bytes().to_be_bytes() {
        return Err(invalid());
    }
    let sig = Signature::<MlDsa87>::try_from(&m[BODY..]).map_err(|_| invalid())?;
    verifying_key(pk)?
        .verify(&transcript(pk, &m[..BODY]), &sig)
        .map_err(|_| invalid())?;
    Ok(h)
}

fn revision(m: &[u8]) -> u64 {
    u64::from_be_bytes(m[40..48].try_into().expect("fixed manifest layout"))
}

/// Create a signed revision. The caller must use a fresh object key and ID.
/// Previous manifest must be signed by the same authority for the same series.
pub fn sign(
    object: &Path,
    secret: &Path,
    series: [u8; 32],
    previous: Option<&Path>,
    output: &Path,
) -> io::Result<u64> {
    absent(output)?;
    let sk = signing_key(&bounded(secret, true, 40)?)?;
    let pk = public_bytes(&sk);
    let (h, d) = snapshot(object)?;
    let (number, prev) = match previous {
        Some(path) => {
            let m = bounded(path, false, MANIFEST)?;
            let old = validate_manifest(&m, &pk, &series)?;
            if old.bytes()[24..56] == h.bytes()[24..56] {
                return Err(invalid());
            }
            (revision(&m).checked_add(1).ok_or_else(invalid)?, digest(&m))
        }
        None => (1, [0; 128]),
    };
    let mut body = MAGIC.to_vec();
    body.extend_from_slice(&series);
    body.extend_from_slice(&number.to_be_bytes());
    body.extend_from_slice(&prev);
    body.extend_from_slice(&h.object_bytes().to_be_bytes());
    body.extend_from_slice(h.bytes());
    body.extend_from_slice(&d);
    let sig: Signature<MlDsa87> = sk
        .try_sign(&transcript(&pk, &body))
        .map_err(|_| invalid())?;
    staged(output, |out| {
        out.write_all(&body)?;
        out.write_all(&sig.encode())
    })?;
    Ok(number)
}

/// Initialize once, with an independently authenticated authority and series.
pub fn init(state: &Path, public: &Path, series: [u8; 32]) -> io::Result<()> {
    let pk = bounded(public, false, 2600)?;
    verifying_key(&pk)?;
    absent(state)?;
    DirBuilder::new().mode(0o700).create(state)?;
    staged(&state.join("lock"), |_| Ok(()))?;
    staged(&state.join("head"), |out| {
        out.write_all(STATE)?;
        out.write_all(&series)?;
        out.write_all(&pk)
    })?;
    File::open(state)?.sync_all()?;
    File::open(parent(state))?.sync_all()
}

// An existing state with missing or malformed head is never initialized here.
// All cooperating operations hold an exclusive lock on the stable inode.
fn lock_state(state: &Path) -> io::Result<File> {
    let m = fs::symlink_metadata(state)?;
    if !m.is_dir() || m.permissions().mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(state.join("lock"))?;
    let m = f.metadata()?;
    if !m.is_file() || m.permissions().mode() & 0o077 != 0 || m.len() != 0 {
        return Err(invalid());
    }
    f.lock()?;
    Ok(f)
}

fn head(state: &Path) -> io::Result<Vec<u8>> {
    let s = bounded(&state.join("head"), true, ANCHOR + MANIFEST)?;
    if (s.len() != ANCHOR && s.len() != ANCHOR + MANIFEST) || &s[..8] != STATE {
        return Err(invalid());
    }
    verifying_key(&s[40..ANCHOR])?;
    if s.len() > ANCHOR {
        validate_manifest(&s[ANCHOR..], &s[40..ANCHOR], &s[8..40])?;
    }
    Ok(s.to_vec())
}

fn replace_head(state: &Path, anchor: &[u8], m: &[u8]) -> io::Result<()> {
    let mut tmp = NamedTempFile::new_in(state)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(anchor)?;
    tmp.write_all(m)?;
    tmp.as_file().sync_all()?;
    let file = tmp.persist(state.join("head")).map_err(|e| e.error)?;
    file.sync_all()?;
    File::open(state)?.sync_all()
}

/// Advance by exactly one signed successor after verifying all object bytes.
/// This authenticates ciphertext, not the availability/correctness of its key.
pub fn accept(state: &Path, object: &Path, manifest: &Path) -> io::Result<u64> {
    let _lock = lock_state(state)?;
    let s = head(state)?;
    let m = bounded(manifest, false, MANIFEST)?;
    let h = validate_manifest(&m, &s[40..ANCHOR], &s[8..40])?;
    let (number, prev) = if s.len() == ANCHOR {
        (1, [0; 128])
    } else {
        let current = &s[ANCHOR..];
        if current[208..240] == h.bytes()[24..56] {
            return Err(invalid());
        }
        (
            revision(current).checked_add(1).ok_or_else(invalid)?,
            digest(current),
        )
    };
    if revision(&m) != number || m[48..176] != prev {
        return Err(invalid());
    }
    let (actual, d) = snapshot(object)?;
    if actual != h || m[248..BODY] != d {
        return Err(invalid());
    }
    replace_head(state, &s[..ANCHOR], &m)?;
    Ok(number)
}

/// Open exactly the accepted current snapshot, not an arbitrary valid revision.
/// Hash the same stream consumed by record authentication and decryption.
/// Publication occurs only after the full digest and all AEAD checks agree.
pub fn open(state: &Path, object: &Path, key: &Path, output: &Path) -> io::Result<u64> {
    let _lock = lock_state(state)?;
    let s = head(state)?;
    if s.len() == ANCHOR {
        return Err(invalid());
    }
    let m = &s[ANCHOR..];
    let expected = validate_manifest(m, &s[40..ANCHOR], &s[8..40])?;
    let f = regular(object, false)?;
    let len = f.metadata()?.len();
    if len != expected.object_bytes() {
        return Err(invalid());
    }
    let mut reader = HashReader::new(f);
    let mut k = regular(key, true)?;
    staged(output, |out| {
        let h = open_data(&mut reader, len, &mut k, Some(out), Some(expected.suite()))?;
        if h != expected || reader.finish().as_slice() != &m[248..BODY] {
            return Err(invalid());
        }
        Ok(())
    })?;
    Ok(revision(m))
}

/// Inspect the trusted current head (zero means no accepted revision yet).
pub fn current(state: &Path) -> io::Result<u64> {
    let _lock = lock_state(state)?;
    let s = head(state)?;
    Ok(if s.len() == ANCHOR {
        0
    } else {
        revision(&s[ANCHOR..])
    })
}
