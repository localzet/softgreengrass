//! SGG3-PQ-1 static multiple-interpretation containers.
//! Trusted local POSIX paths and immutable input files only.
use crate::{
    container::{absent, eof, exact, invalid, regular, rng, staged},
    hm, xor,
};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use tiny_keccak::{Hasher, Kmac};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"SGGRASS3";
const HEADER_BYTES: usize = 96;
const ROOT_BYTES: usize = 128;
const LOCATOR_BYTES: usize = 128;
const TAG_BYTES: usize = 128;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Geometry {
    raw: [u8; HEADER_BYTES],
    slots: u16,
    block: usize,
    blocks: u64,
}

impl Geometry {
    pub fn new(slots: u16, block: usize, blocks: u64, salt: [u8; 64]) -> io::Result<Self> {
        if !(1..=16).contains(&slots)
            || !(4096..=4194304).contains(&block)
            || !block.is_power_of_two()
            || !(1..=1048576).contains(&blocks)
        {
            return Err(invalid());
        }
        let mut raw = [0; HEADER_BYTES];
        raw[..8].copy_from_slice(MAGIC);
        raw[8..10].copy_from_slice(&3u16.to_be_bytes());
        raw[10..12].copy_from_slice(&1u16.to_be_bytes());
        raw[12..14].copy_from_slice(&slots.to_be_bytes());
        raw[16..20].copy_from_slice(&(block as u32).to_be_bytes());
        raw[20..28].copy_from_slice(&blocks.to_be_bytes());
        raw[28..92].copy_from_slice(&salt);
        Ok(Self {
            raw,
            slots,
            block,
            blocks,
        })
    }

    pub fn parse(raw: &[u8]) -> io::Result<Self> {
        if raw.len() != HEADER_BYTES
            || &raw[..8] != MAGIC
            || raw[8..12] != [0, 3, 0, 1]
            || raw[14..16] != [0; 2]
            || raw[92..96] != [0; 4]
        {
            return Err(invalid());
        }
        Self::new(
            u16::from_be_bytes(raw[12..14].try_into().map_err(|_| invalid())?),
            u32::from_be_bytes(raw[16..20].try_into().map_err(|_| invalid())?) as usize,
            u64::from_be_bytes(raw[20..28].try_into().map_err(|_| invalid())?),
            raw[28..92].try_into().map_err(|_| invalid())?,
        )
    }

    pub fn bytes(&self) -> &[u8; HEADER_BYTES] {
        &self.raw
    }

    pub fn slots(&self) -> u16 {
        self.slots
    }

    pub fn block(&self) -> usize {
        self.block
    }

    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    pub fn capacity(&self) -> u64 {
        self.block as u64 * self.blocks
    }

    pub fn slot_bytes(&self) -> u64 {
        320 + self.blocks * (self.block as u64 + TAG_BYTES as u64)
    }

    pub fn object_bytes(&self) -> u64 {
        HEADER_BYTES as u64 + u64::from(self.slots) * self.slot_bytes()
    }

    fn offset(&self, i: u16) -> u64 {
        HEADER_BYTES as u64 + u64::from(i) * self.slot_bytes()
    }
}

fn context_digest(context: &str) -> io::Result<[u8; 128]> {
    // Limit the normalized byte length; do not strip BOM or whitespace.
    let mut p = String::new();
    for c in context.nfc() {
        p.push(c);
        if p.len() > (1 << 20) {
            return Err(invalid());
        }
    }
    let mut d = [0; 128];
    d[..64].copy_from_slice(&Sha3_512::digest(p.as_bytes()));
    d[64..].copy_from_slice(&Sha512::digest(p.as_bytes()));
    Ok(d)
}

fn context_for(h: &Geometry, i: u16, d: &[u8; 128]) -> [u8; 226] {
    let mut e = [0; 226];
    e[..96].copy_from_slice(h.bytes());
    e[96..98].copy_from_slice(&i.to_be_bytes());
    e[98..].copy_from_slice(d);
    e
}

fn domain(d: u8, x: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(5 + x.len());
    input.extend_from_slice(b"SGG3");
    input.push(d);
    input.extend_from_slice(x);
    input
}

fn a(root: &[u8], d: u8, x: &[u8], out: &mut [u8]) {
    let mut k = Kmac::v256(&root[..64], b"SGG3");
    k.update(&domain(d, x));
    k.finalize(out);
}

fn b(root: &[u8], d: u8, x: &[u8]) -> io::Result<[u8; 64]> {
    hm(&root[64..], &domain(d, x)).map_err(|_| invalid())
}

fn locator(root: &[u8], e: &[u8; 226]) -> io::Result<[u8; LOCATOR_BYTES]> {
    let mut v = [0; LOCATOR_BYTES];
    a(root, 1, e, &mut v[..64]);
    v[64..].copy_from_slice(&b(root, 1, e)?);
    Ok(v)
}

fn record_context(e: &[u8; 226], v: &[u8; LOCATOR_BYTES], kind: u8, j: u64, n: usize) -> [u8; 367] {
    let mut r = [0; 367];
    r[..226].copy_from_slice(e);
    r[226] = kind;
    r[227..235].copy_from_slice(&j.to_be_bytes());
    r[235..239].copy_from_slice(&(n as u32).to_be_bytes());
    r[239..].copy_from_slice(v);
    r
}

fn stream(root: &[u8], r: &[u8; 367], input: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    // SGG3 uses one fixed-output KMAC invocation for the ENTIRE record.
    let mut out = Zeroizing::new(vec![0; input.len()]);
    a(root, 2, r, &mut out);
    xor(&mut out, input);
    let mut x = [0; 371];
    x[..367].copy_from_slice(r);
    for (i, chunk) in out.chunks_mut(64).enumerate() {
        x[367..].copy_from_slice(&(i as u32).to_be_bytes());
        let y = Zeroizing::new(b(root, 2, &x)?);
        xor(chunk, &y[..]);
    }
    Ok(out)
}

fn tags(root: &[u8], r: &[u8; 367], c: &[u8]) -> io::Result<[u8; TAG_BYTES]> {
    let mut input = Vec::with_capacity(r.len() + c.len());
    input.extend_from_slice(r);
    input.extend_from_slice(c);
    let mut t = [0; TAG_BYTES];
    a(root, 3, &input, &mut t[..64]);
    t[64..].copy_from_slice(&b(root, 3, &input)?);
    Ok(t)
}

fn seal_record(root: &[u8], r: &[u8; 367], m: &[u8]) -> io::Result<Vec<u8>> {
    let c = stream(root, r, m)?;
    let t = tags(root, r, &c)?;
    let mut out = Vec::with_capacity(c.len() + TAG_BYTES);
    out.extend_from_slice(&c);
    out.extend_from_slice(&t);
    Ok(out)
}

fn open_record(root: &[u8], r: &[u8; 367], rec: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let (c, t) = rec.split_at(rec.len().checked_sub(TAG_BYTES).ok_or_else(invalid)?);
    let expected = tags(root, r, c)?;
    if !bool::from(expected.as_slice().ct_eq(t)) {
        return Err(invalid());
    }
    stream(root, r, c)
}

// Rejection sampling for a uniformly random element of 0..n, n <= 16.
fn below(n: usize) -> io::Result<usize> {
    let limit = 256 - 256 % n;
    loop {
        let mut v = [0];
        rng(&mut v)?;
        if usize::from(v[0]) < limit {
            return Ok(usize::from(v[0]) % n);
        }
    }
}

struct Input {
    file: std::fs::File,
    len: u64,
    root: Zeroizing<Vec<u8>>,
}

/// Write a new immutable container and fresh separate 128-byte root files.
/// The input/root-output lists have the same ordering. Slot assignment is
/// random and not returned. A failure can leave orphan root files. Do not
/// reuse them. Empty input lists create an all-cover object.
pub fn seal(
    sources: &[PathBuf],
    roots: &[PathBuf],
    output: &Path,
    context: &str,
    slots: u16,
    block: usize,
    blocks: u64,
) -> io::Result<Geometry> {
    let mut salt = [0; 64];
    rng(&mut salt)?;
    let h = Geometry::new(slots, block, blocks, salt)?;
    let d = context_digest(context)?;
    if sources.len() != roots.len() || sources.len() > usize::from(slots) {
        return Err(invalid());
    }
    absent(output)?;
    for (i, path) in roots.iter().enumerate() {
        absent(path)?;
        if path == output || roots[..i].contains(path) {
            return Err(invalid());
        }
    }
    let mut inputs: Vec<Input> = Vec::with_capacity(sources.len());
    for path in sources {
        let file = regular(path, false)?;
        let len = file.metadata()?.len();
        if len > h.capacity() {
            return Err(invalid());
        }
        let mut root = Zeroizing::new(vec![0; ROOT_BYTES]);
        loop {
            rng(&mut root)?;
            if root[..64] != root[64..]
                && inputs.iter().all(|other| {
                    root.as_chunks::<64>()
                        .0
                        .iter()
                        .all(|a| other.root.as_chunks::<64>().0.iter().all(|b| a != b))
                })
            {
                break;
            }
        }
        inputs.push(Input { file, len, root });
    }
    let mut order: Vec<_> = (0..usize::from(slots)).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, below(i + 1)?);
    }
    // Each input occupies one of the first m positions in a uniform permutation.
    let mut occupants = vec![None; usize::from(slots)];
    for (i, &slot) in order.iter().take(inputs.len()).enumerate() {
        occupants[slot] = Some(i);
    }
    for (input, path) in inputs.iter().zip(roots) {
        staged(path, |out| out.write_all(&input.root))?;
    }
    staged(output, |out| {
        out.write_all(h.bytes())?;
        let mut cover = vec![0; 65536];
        for (slot, occupant) in occupants.iter().enumerate() {
            if let Some(i) = *occupant {
                let input = &mut inputs[i];
                let e = context_for(&h, slot as u16, &d);
                let v = locator(&input.root, &e)?;
                out.write_all(&v)?;
                let mut meta = Zeroizing::new([0; 64]);
                rng(&mut meta[8..])?;
                meta[..8].copy_from_slice(&input.len.to_be_bytes());
                let r = record_context(&e, &v, 0, 0, 64);
                out.write_all(&seal_record(&input.root, &r, &meta[..])?)?;
                let mut remaining = input.len;
                let mut m = Zeroizing::new(vec![0; block]);
                for j in 0..blocks {
                    let n = remaining.min(block as u64) as usize;
                    input.file.read_exact(&mut m[..n])?;
                    rng(&mut m[n..])?;
                    remaining -= n as u64;
                    let r = record_context(&e, &v, 1, j, block);
                    out.write_all(&seal_record(&input.root, &r, &m)?)?;
                }
                if remaining != 0 {
                    return Err(invalid());
                }
                eof(&mut input.file)?;
            } else {
                let mut left = h.slot_bytes();
                while left != 0 {
                    let n = left.min(cover.len() as u64) as usize;
                    rng(&mut cover[..n])?;
                    out.write_all(&cover[..n])?;
                    left -= n as u64;
                }
            }
        }
        if out.metadata()?.len() != h.object_bytes() {
            return Err(invalid());
        }
        Ok(())
    })?;
    Ok(h)
}

fn open_data(
    source: &Path,
    root: &Path,
    context: &str,
    mut output: Option<&mut std::fs::File>,
) -> io::Result<Geometry> {
    let mut f = regular(source, false)?;
    let h = Geometry::parse(&exact(&mut f, HEADER_BYTES)?)?;
    if f.metadata()?.len() != h.object_bytes() {
        return Err(invalid());
    }
    let d = context_digest(context)?;
    let mut key = regular(root, true)?;
    if key.metadata()?.len() != ROOT_BYTES as u64 {
        return Err(invalid());
    }
    let root = exact(&mut key, ROOT_BYTES)?;
    eof(&mut key)?;
    let mut matches = 0;
    let mut selected = 0;
    for i in 0..h.slots {
        f.seek(SeekFrom::Start(h.offset(i)))?;
        let actual = exact(&mut f, LOCATOR_BYTES)?;
        let e = context_for(&h, i, &d);
        let expected = locator(&root, &e)?;
        if bool::from(expected.as_slice().ct_eq(&actual)) {
            matches += 1;
            selected = i;
        }
    }
    if matches != 1 {
        return Err(invalid());
    }
    let e = context_for(&h, selected, &d);
    let v = locator(&root, &e)?;
    f.seek(SeekFrom::Start(h.offset(selected) + LOCATOR_BYTES as u64))?;
    let r = record_context(&e, &v, 0, 0, 64);
    let meta = open_record(&root, &r, &exact(&mut f, 64 + TAG_BYTES)?)?;
    let mut left = u64::from_be_bytes(meta[..8].try_into().map_err(|_| invalid())?);
    if left > h.capacity() {
        return Err(invalid());
    }
    for j in 0..h.blocks {
        let r = record_context(&e, &v, 1, j, h.block);
        let m = open_record(&root, &r, &exact(&mut f, h.block + TAG_BYTES)?)?;
        let n = left.min(h.block as u64) as usize;
        if let Some(ref mut out) = output {
            out.write_all(&m[..n])?;
        }
        left -= n as u64;
    }
    if left != 0 || f.metadata()?.len() != h.object_bytes() {
        return Err(invalid());
    }
    Ok(h)
}

/// Authenticate every record of exactly one selected slot before publication.
pub fn open(source: &Path, root: &Path, output: &Path, context: &str) -> io::Result<()> {
    staged(output, |out| {
        open_data(source, root, context, Some(out))?;
        Ok(())
    })
}

/// Verify only the selected interpretation, never unrelated slots.
pub fn verify(source: &Path, root: &Path, context: &str) -> io::Result<()> {
    open_data(source, root, context, None)?;
    Ok(())
}

/// Unauthenticated geometry only.
pub fn inspect(source: &Path) -> io::Result<Geometry> {
    let mut f = regular(source, false)?;
    let h = Geometry::parse(&exact(&mut f, HEADER_BYTES)?)?;
    if f.metadata()?.len() != h.object_bytes() {
        return Err(invalid());
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn published_article_vector() {
        let h = Geometry::new(2, 4096, 1, std::array::from_fn(|i| i as u8)).unwrap();
        let root: Vec<u8> = (0..128).collect();
        let d = context_digest("public context").unwrap();
        let e = context_for(&h, 0, &d);
        let v = locator(&root, &e).unwrap();
        let mut meta = [0; 64];
        meta[..8].copy_from_slice(&3u64.to_be_bytes());
        for (i, b) in meta[8..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let r = record_context(&e, &v, 0, 0, 64);
        let mr = seal_record(&root, &r, &meta).unwrap();
        let mut m = vec![0; 4096];
        m[..3].copy_from_slice(b"abc");
        let r = record_context(&e, &v, 1, 0, 4096);
        let dr = seal_record(&root, &r, &m).unwrap();
        let mut object = h.bytes().to_vec();
        object.extend_from_slice(&v);
        object.extend_from_slice(&mr);
        object.extend_from_slice(&dr);
        object.resize(h.object_bytes() as usize, 0); // PUBLIC FIXTURE ONLY
        assert_eq!(object.len(), 9184);
        assert_eq!(
            hex::encode(Sha512::digest(&object)),
            "ef9cf66c2fdcc2c76e434155027d9693d6c385ffc58030368e962fbc97a44742f81518fb105ebd98612f50b43978d0b04993c46db35ed304f4fdfe14ecc09197"
        );
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path();
        fs::write(p.join("object"), &object).unwrap();
        fs::write(p.join("key"), &root).unwrap();
        fs::set_permissions(p.join("key"), fs::Permissions::from_mode(0o600)).unwrap();
        open(
            &p.join("object"),
            &p.join("key"),
            &p.join("out"),
            "public context",
        )
        .unwrap();
        assert_eq!(fs::read(p.join("out")).unwrap(), b"abc");
        // Even a second locator match alone must reject the entire opening.
        let e1 = context_for(&h, 1, &d);
        let v1 = locator(&root, &e1).unwrap();
        let offset = h.offset(1) as usize;
        object[offset..offset + LOCATOR_BYTES].copy_from_slice(&v1);
        fs::write(p.join("object"), &object).unwrap();
        assert!(verify(&p.join("object"), &p.join("key"), "public context").is_err());
    }
}
