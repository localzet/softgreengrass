//! One-attempt information-theoretic share authentication, trusted dealer.
//! Fixed-width field arithmetic; no machine-side secrecy certification.
use super::*;
use crate::field::{Kind, Polynomial};
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use subtle::ConstantTimeEq;

const KEYS: &[u8; 8] = b"SGG4SAK1";
const TAGS: &[u8; 8] = b"SGG4SAT1";
const PREFIX: usize = 160;
const FIELD: usize = 66;

fn sample(source: &mut Option<File>) -> io::Result<Zeroizing<[u8; FIELD]>> {
    let mut b = Zeroizing::new([0; FIELD]);
    loop {
        match source.as_mut() {
            Some(f) => f.read_exact(&mut b[..])?,
            None => rng(&mut b[..])?,
        }
        b[0] &= 1;
        if Kind::F521.is_canonical(&b[..]) {
            return Ok(b);
        }
    }
}

fn read_inputs(paths: &[PathBuf]) -> io::Result<(ShareSet, Vec<(u8, File)>)> {
    if !(2..=MAX_SHARES).contains(&paths.len()) {
        return Err(invalid());
    }
    let mut inputs = Vec::new();
    let mut expected = None;
    for path in paths {
        let mut f = regular(path, true)?;
        let (set, x) = ShareSet::read(&mut f)?;
        if expected.as_ref().is_some_and(|s| s != &set) || inputs.iter().any(|(i, _)| *i == x) {
            return Err(invalid());
        }
        expected = Some(set);
        inputs.push((x, f));
    }
    inputs.sort_by_key(|(x, _)| *x);
    Ok((expected.ok_or_else(invalid)?, inputs))
}

fn ticket_prefix(set: &ShareSet, id: &[u8; 32], demo: bool) -> [u8; PREFIX] {
    let mut b = [0; PREFIX];
    b[..8].copy_from_slice(TAGS);
    b[8..120].copy_from_slice(&set.encode(0));
    b[120..152].copy_from_slice(id);
    b[152] = u8::from(demo);
    b
}

fn init_poly(key: &[u8], prefix: &[u8], set: &ShareSet, x: u8) -> io::Result<Polynomial> {
    let mut poly = Polynomial::new(Kind::F521, &key[..FIELD], &key[FIELD..])
        .map_err(|_| invalid())?;
    poly.update(prefix);
    poly.update(&set.encode(x));
    Ok(poly)
}

/// Trusted dealer must authenticate the origin and consistency of ALL n shares.
/// Use independent external uniform entropy, never reused. None is a demo.
/// Public tags and private verifier keys are individually no-clobber.
pub fn issue(
    shares: &[PathBuf],
    tags: &Path,
    verifier: &Path,
    entropy: Option<&Path>,
) -> io::Result<()> {
    absent(tags)?;
    absent(verifier)?;
    if tags == verifier {
        return Err(invalid());
    }
    let (set, inputs) = read_inputs(shares)?;
    if inputs.len() != usize::from(set.count) {
        return Err(invalid());
    }
    let mut id = [0; 32];
    rng(&mut id)?;
    let prefix = ticket_prefix(&set, &id, entropy.is_none());
    let mut source = entropy.map(|p| regular(p, true)).transpose()?;
    let mut keys = Zeroizing::new(Vec::new());
    let mut public = prefix.to_vec();
    for (x, mut f) in inputs {
        let a = sample(&mut source)?;
        let z = sample(&mut source)?;
        let mut pair = Zeroizing::new(Vec::with_capacity(2 * FIELD));
        pair.extend_from_slice(&a[..]);
        pair.extend_from_slice(&z[..]);
        let mut poly = init_poly(&pair, &prefix, &set, x)?;
        for _ in 0..=set.header.blocks() {
            let body = exact(&mut f, set.header.record_key_bytes())?;
            poly.update(&body);
        }
        eof(&mut f)?;
        keys.extend_from_slice(&pair);
        public.extend_from_slice(&poly.finish());
    }
    // Private verifier is written first. A failure may leave an orphan.
    staged(verifier, |out| {
        out.write_all(KEYS)?;
        out.write_all(&prefix[8..])?;
        out.write_all(&keys)
    })?;
    staged(tags, |out| out.write_all(&public))
}

fn bounded(path: &Path, secret: bool, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut f = regular(path, secret)?;
    let len = f.metadata()?.len();
    if len > max as u64 {
        return Err(invalid());
    }
    let b = exact(&mut f, len as usize)?;
    eof(&mut f)?;
    Ok(b)
}

fn burn_ticket(registry: &Path, prefix: &[u8]) -> io::Result<()> {
    let m = fs::symlink_metadata(registry)?;
    if !m.is_dir() || m.permissions().mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let id: String = prefix[120..152]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(registry.join(format!("share-auth-{id}")))?;
    f.write_all(prefix)?;
    f.sync_all()?;
    File::open(registry)?.sync_all()
}

/// One attempt per verifier bundle, even if a selected share fails. The
/// verifier file and registry must be trusted, private and non-rollbackable.
/// No plaintext/key publication before every selected share authenticates.
pub fn recover(
    shares: &[PathBuf],
    tags: &Path,
    verifier: &Path,
    registry: &Path,
    output: &Path,
) -> io::Result<ShareSet> {
    absent(output)?;
    let keys = bounded(verifier, true, PREFIX + 2 * FIELD * MAX_SHARES)?;
    if keys.len() < PREFIX || &keys[..8] != KEYS || keys[152] > 1 || keys[153..160] != [0; 7] {
        return Err(invalid());
    }
    let count = usize::from(keys[8 + 105]);
    if !(2..=MAX_SHARES).contains(&count) || keys.len() != PREFIX + count * 2 * FIELD {
        return Err(invalid());
    }
    let mut prefix = keys[..PREFIX].to_vec();
    prefix[..8].copy_from_slice(TAGS);
    burn_ticket(registry, &prefix)?;
    let public = bounded(tags, false, PREFIX + FIELD * MAX_SHARES)?;
    if public.len() != PREFIX + count * FIELD || public[..PREFIX] != prefix {
        return Err(invalid());
    }
    let (set, mut inputs) = read_inputs(shares)?;
    if inputs.len() != usize::from(set.threshold) || prefix[8..120] != set.encode(0) {
        return Err(invalid());
    }
    let mut polys = Vec::new();
    let mut indices = Vec::new();
    for (x, _) in &inputs {
        let offset = PREFIX + (usize::from(*x) - 1) * 2 * FIELD;
        polys.push(init_poly(
            &keys[offset..offset + 2 * FIELD],
            &prefix,
            &set,
            *x,
        )?);
        indices.push(*x);
    }
    let ws = weights(&indices);
    staged(output, |out| {
        super::prefix(out, &set.header)?;
        let mut valid = true;
        for _ in 0..=set.header.blocks() {
            let mut record = Zeroizing::new(vec![0; set.header.record_key_bytes()]);
            for (((_, f), poly), &w) in inputs.iter_mut().zip(&mut polys).zip(&ws) {
                let body = exact(f, record.len())?;
                poly.update(&body);
                for (s, &y) in record.iter_mut().zip(body.iter()) {
                    *s ^= mul(w, y);
                }
            }
            valid &= validate_record(&set.header, &record).is_ok();
            out.write_all(&record)?;
        }
        for ((x, f), poly) in inputs.iter_mut().zip(polys) {
            eof(f)?;
            let offset = PREFIX + (usize::from(*x) - 1) * FIELD;
            let tag = poly.finish();
            valid &= bool::from(tag.as_slice().ct_eq(&public[offset..offset + FIELD]));
        }
        if !valid {
            return Err(invalid());
        }
        Ok(())
    })?;
    Ok(set)
}
