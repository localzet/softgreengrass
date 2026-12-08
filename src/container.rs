//! Trusted local POSIX filesystem only. Immutable objects, fresh key per object.
//! An OTP registry must be durable, private, unique and never rolled back.
use crate::{open_record, seal_record, Header, Suite};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub(crate) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid SGG4 input or authentication failure",
    )
}
fn crypto<T>(r: Result<T, crate::Error>) -> io::Result<T> {
    r.map_err(|_| invalid())
}
pub(crate) fn regular(p: &Path, secret: bool) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)?;
    let m = f.metadata()?;
    if !m.is_file() || (secret && m.permissions().mode() & 0o077 != 0) {
        return Err(invalid());
    }
    Ok(f)
}
pub(crate) fn parent(p: &Path) -> &Path {
    p.parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
pub(crate) fn absent(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination exists",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
pub(crate) fn staged<F>(p: &Path, write: F) -> io::Result<()>
where
    F: FnOnce(&mut File) -> io::Result<()>,
{
    absent(p)?;
    let mut tmp = NamedTempFile::new_in(parent(p))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    write(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    let f = tmp.persist_noclobber(p).map_err(|e| e.error)?;
    f.sync_all()?;
    File::open(parent(p))?.sync_all()?;
    Ok(())
}
pub(crate) fn rng(out: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(out).map_err(|_| io::Error::other("OS random generator failed"))
}
pub(crate) fn exact(f: &mut impl Read, n: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(vec![0; n]);
    f.read_exact(&mut b)?;
    Ok(b)
}
pub(crate) fn eof(f: &mut impl Read) -> io::Result<()> {
    if f.read(&mut [0u8; 1])? != 0 {
        Err(invalid())
    } else {
        Ok(())
    }
}
fn header(f: &mut impl Read) -> io::Result<Header> {
    crypto(Header::parse(&exact(f, 64)?))
}
fn key_header_read(f: &mut impl Read, len: u64) -> io::Result<Header> {
    let p = exact(f, 72)?;
    let h = crypto(Header::parse(&p[8..]))?;
    crypto(h.validate_envelope_prefix(&p, len))?;
    Ok(h)
}
pub(crate) fn key_header(f: &mut File) -> io::Result<Header> {
    let len = f.metadata()?.len();
    key_header_read(f, len)
}
fn capacity(h: &Header) -> u64 {
    h.block() as u64 * h.blocks()
}
fn fresh_header(s: Suite, b: usize, n: u64) -> io::Result<Header> {
    let mut id = [0; 32];
    rng(&mut id)?;
    crypto(Header::new(s, b, n, id))
}
pub(crate) fn prefix(f: &mut File, h: &Header) -> io::Result<()> {
    f.write_all(b"SGG4KEY1")?;
    f.write_all(h.bytes())
}

fn seal_data(src: &mut File, dst: &mut File, key: &mut File, h: &Header) -> io::Result<()> {
    let size = src.metadata()?.len();
    if size > capacity(h) {
        return Err(invalid());
    }
    let mut remaining = size;
    let static_key = h
        .suite()
        .static_key_bytes()
        .map(|n| exact(key, n))
        .transpose()?;
    dst.write_all(h.bytes())?;
    for j in 0..=h.blocks() {
        let mut m = Zeroizing::new(vec![0; h.block()]);
        if j == 0 {
            m[..8].copy_from_slice(&size.to_be_bytes());
        } else {
            let q = remaining.min(h.block() as u64) as usize;
            src.read_exact(&mut m[..q])?;
            remaining -= q as u64;
        }
        let per_record;
        let k = match &static_key {
            Some(k) => &k[..],
            None => {
                per_record = exact(key, h.record_key_bytes())?;
                &per_record[..]
            }
        };
        dst.write_all(&crypto(seal_record(h, j, &m, k))?)?;
    }
    if remaining != 0 {
        return Err(invalid());
    }
    eof(src)?;
    eof(key)
}
/// Creates a new key envelope before publishing the object. Failures may leave an orphan key.
pub fn seal_file(
    src: &Path,
    dst: &Path,
    key: &Path,
    s: Suite,
    b: usize,
    n: Option<u64>,
) -> io::Result<Header> {
    let kb = s.static_key_bytes().ok_or_else(invalid)?;
    absent(dst)?;
    absent(key)?;
    if dst == key {
        return Err(invalid());
    }
    let mut f = regular(src, false)?;
    let size = f.metadata()?.len();
    if !matches!(b, 4096 | 65536 | 1048576) {
        return Err(invalid());
    }
    let h = fresh_header(s, b, n.unwrap_or_else(|| size.div_ceil(b as u64).max(1)))?;
    if size > capacity(&h) {
        return Err(invalid());
    }
    staged(key, |out| {
        prefix(out, &h)?;
        let mut k = Zeroizing::new(vec![0; kb]);
        rng(&mut k)?;
        out.write_all(&k)
    })?;
    let mut k = regular(key, true)?;
    if key_header(&mut k)? != h {
        return Err(invalid());
    }
    staged(dst, |out| seal_data(&mut f, out, &mut k, &h))?;
    Ok(h)
}
/// Entropy source is an independent, secret, uniform, never-reused file.
/// The library does not certify entropy. None uses OS CSPRNG, demo only.
pub fn prepare_absolute(
    key: &Path,
    s: Suite,
    b: usize,
    n: u64,
    entropy: Option<&Path>,
) -> io::Result<Header> {
    let kind = s.field().ok_or_else(invalid)?;
    let t = kind.bytes();
    let h = fresh_header(s, b, n)?;
    let mut entropy = entropy.map(|p| regular(p, true)).transpose()?;
    let mut read = |buf: &mut [u8]| match entropy.as_mut() {
        Some(f) => f.read_exact(buf),
        None => rng(buf),
    };
    staged(key, |out| {
        prefix(out, &h)?;
        let mut pad = Zeroizing::new(vec![0; b]);
        let mut field = Zeroizing::new(vec![0; t]);
        for _ in 0..=n {
            read(&mut pad)?;
            out.write_all(&pad)?;
            for _ in 0..2 {
                loop {
                    read(&mut field)?;
                    // Both moduli have bit length one less than the next multiple of eight
                    // for 255, and seven fewer for 521.
                    field[0] &= if t == 66 { 1 } else { 127 };
                    if kind.is_canonical(&field) {
                        break;
                    }
                }
                out.write_all(&field)?;
            }
        }
        Ok(())
    })?;
    Ok(h)
}
fn burn(registry: &Path, h: &Header) -> io::Result<()> {
    let m = fs::symlink_metadata(registry)?;
    if !m.is_dir() || m.permissions().mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let id: String = h.bytes()[24..56]
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect();
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(registry.join(id))?;
    f.write_all(h.bytes())?;
    f.sync_all()?;
    File::open(registry)?.sync_all()?;
    Ok(())
}
pub fn seal_prepared(src: &Path, dst: &Path, key: &Path, registry: &Path) -> io::Result<Header> {
    absent(dst)?;
    let mut f = regular(src, false)?;
    let mut k = regular(key, true)?;
    let h = key_header(&mut k)?;
    if h.suite().static_key_bytes().is_some() || f.metadata()?.len() > capacity(&h) {
        return Err(invalid());
    }
    burn(registry, &h)?; // permanent even on failure
    staged(dst, |out| seal_data(&mut f, out, &mut k, &h))?;
    Ok(h)
}
pub(crate) fn open_data(
    src: &mut impl Read,
    src_len: u64,
    key: &mut impl Read,
    key_len: u64,
    mut out: Option<&mut File>,
    expected: Option<Suite>,
) -> io::Result<Header> {
    let h = header(src)?;
    if expected.is_some_and(|s| s != h.suite())
        || src_len != h.object_bytes()
        || key_header_read(key, key_len)? != h
    {
        return Err(invalid());
    }
    let static_key = h
        .suite()
        .static_key_bytes()
        .map(|n| exact(key, n))
        .transpose()?;
    let mut remaining = 0;
    for j in 0..=h.blocks() {
        let rec = exact(src, h.block() + h.suite().tag_bytes())?;
        let per_record;
        let k = match &static_key {
            Some(k) => &k[..],
            None => {
                per_record = exact(key, h.record_key_bytes())?;
                &per_record[..]
            }
        };
        let m = crypto(open_record(&h, j, &rec, k))?;
        if j == 0 {
            remaining = u64::from_be_bytes(m[..8].try_into().map_err(|_| invalid())?);
            if remaining > capacity(&h) || m[8..].iter().any(|&v| v != 0) {
                return Err(invalid());
            }
        } else {
            let q = remaining.min(h.block() as u64) as usize;
            if m[q..].iter().any(|&v| v != 0) {
                return Err(invalid());
            }
            if let Some(ref mut f) = out {
                f.write_all(&m[..q])?
            }
            remaining -= q as u64;
        }
    }
    eof(src)?;
    eof(key)?;
    if remaining != 0 {
        return Err(invalid());
    }
    Ok(h)
}
pub fn open_file(
    src: &Path,
    dst: &Path,
    key: &Path,
    expected: Option<Suite>,
) -> io::Result<Header> {
    let mut f = regular(src, false)?;
    let mut k = regular(key, true)?;
    let len = f.metadata()?.len();
    let key_len = k.metadata()?.len();
    let mut result = None;
    staged(dst, |out| {
        result = Some(open_data(
            &mut f,
            len,
            &mut k,
            key_len,
            Some(out),
            expected,
        )?);
        Ok(())
    })?;
    result.ok_or_else(invalid)
}
pub fn verify_file(src: &Path, key: &Path, expected: Option<Suite>) -> io::Result<Header> {
    let mut f = regular(src, false)?;
    let len = f.metadata()?.len();
    let mut k = regular(key, true)?;
    let key_len = k.metadata()?.len();
    open_data(&mut f, len, &mut k, key_len, None, expected)
}
/// Structural inspection only, never authenticated.
pub fn inspect_file(src: &Path) -> io::Result<Header> {
    let mut f = regular(src, false)?;
    let h = header(&mut f)?;
    if f.metadata()?.len() != h.object_bytes() {
        return Err(invalid());
    }
    Ok(h)
}
