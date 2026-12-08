//! Detached sender authentication for a computational SGG4 object and its
//! HYBRID-PQ v1 packet. Immutable inputs and independently trusted keys required.
use crate::{
    container::{absent, eof, exact, invalid, open_data, regular, rng, staged},
    digest_reader::HashReader,
    hybrid, Header,
};
use ml_dsa::{
    KeyExport, KeyInit, Keypair, MlDsa87, Signature, Signer, SigningKey, Verifier, VerifyingKey,
};
use std::{
    io::{self, Cursor, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

const PK_MAGIC: &[u8; 8] = b"SGG4SPK1";
const SK_MAGIC: &[u8; 8] = b"SGG4SSK1";
const SIG_MAGIC: &[u8; 8] = b"SGG4SIG1";
const PK_LEN: usize = 2600;
const SK_LEN: usize = 40;
const SIG_LEN: usize = 4635;
const MAX_PACKET: usize = 2072;
const DOMAIN: &[u8] = b"SGG4/SIGNED-TRANSFER/v1\0";

pub(crate) fn bounded(path: &Path, secret: bool, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut f = regular(path, secret)?;
    let len = f.metadata()?.len();
    if len > max as u64 {
        return Err(invalid());
    }
    let bytes = exact(&mut f, len as usize)?;
    eof(&mut f)?;
    Ok(bytes)
}

pub(crate) fn signing_key(bytes: &[u8]) -> io::Result<SigningKey<MlDsa87>> {
    if bytes.len() != SK_LEN || &bytes[..8] != SK_MAGIC {
        return Err(invalid());
    }
    let seed = Zeroizing::new(<[u8; 32]>::try_from(&bytes[8..]).map_err(|_| invalid())?);
    Ok(SigningKey::from_seed(&(*seed).into()))
}

pub(crate) fn public_bytes(sk: &SigningKey<MlDsa87>) -> Vec<u8> {
    let mut out = PK_MAGIC.to_vec();
    out.extend_from_slice(&sk.verifying_key().to_bytes());
    out
}

pub(crate) fn verifying_key(bytes: &[u8]) -> io::Result<VerifyingKey<MlDsa87>> {
    if bytes.len() != PK_LEN || &bytes[..8] != PK_MAGIC {
        return Err(invalid());
    }
    VerifyingKey::new_from_slice(&bytes[8..]).map_err(|_| invalid())
}

pub fn keygen(secret: &Path, public: &Path) -> io::Result<()> {
    absent(secret)?;
    absent(public)?;
    if secret == public {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new([0u8; SK_LEN]);
    bytes[..8].copy_from_slice(SK_MAGIC);
    rng(&mut bytes[8..])?;
    let sk = signing_key(&bytes[..])?;
    let pk = public_bytes(&sk);
    staged(secret, |f| f.write_all(&bytes[..]))?;
    staged(public, |f| f.write_all(&pk))
}

// Structural validation and streaming dual digest of the *entire* object.
// The packet is supplied as a bounded in-memory snapshot.
fn packet_header(packet: &[u8]) -> io::Result<Header> {
    if packet.len() < 1736 || &packet[..8] != b"SGG4HPQ1" {
        return Err(invalid());
    }
    let h = Header::parse(&packet[8..72]).map_err(|_| invalid())?;
    let k = h.suite().static_key_bytes().ok_or_else(invalid)?;
    if packet.len() != 1736 + k + 16 {
        return Err(invalid());
    }
    Ok(h)
}

fn manifest_bytes(pk: &[u8], length: u64, digest: &[u8; 128], packet: &[u8]) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(pk);
    m.extend_from_slice(&length.to_be_bytes());
    m.extend_from_slice(digest);
    m.extend_from_slice(&(packet.len() as u64).to_be_bytes());
    m.extend_from_slice(packet);
    m
}

fn manifest(object: &Path, packet: &[u8], pk: &[u8]) -> io::Result<(Vec<u8>, [u8; 128])> {
    let h = packet_header(packet)?;
    let f = regular(object, false)?;
    let length = f.metadata()?.len();
    if length != h.object_bytes() {
        return Err(invalid());
    }
    let mut f = HashReader::new(f);
    let raw = exact(&mut f, 64)?;
    if raw.as_slice() != h.bytes() {
        return Err(invalid());
    }
    let mut buffer = vec![0; 65536];
    let mut left = length - 64;
    while left != 0 {
        let n = left.min(buffer.len() as u64) as usize;
        f.read_exact(&mut buffer[..n])?;
        left -= n as u64;
    }
    eof(&mut f)?;
    let digest = f.finish();
    Ok((manifest_bytes(pk, length, &digest, packet), digest))
}

pub fn sign(object: &Path, packet: &Path, secret: &Path, output: &Path) -> io::Result<()> {
    absent(output)?;
    let sk = signing_key(&bounded(secret, true, SK_LEN)?)?;
    let pk = public_bytes(&sk);
    let p = bounded(packet, false, MAX_PACKET)?;
    let (m, _) = manifest(object, &p, &pk)?;
    let sig: Signature<MlDsa87> = sk.try_sign(&m).map_err(|_| invalid())?;
    let encoded = sig.encode();
    staged(output, |f| {
        f.write_all(SIG_MAGIC)?;
        f.write_all(&encoded)
    })
}

fn authenticated_packet(
    object: &Path,
    packet: &Path,
    signature: &Path,
    trusted_public: &Path,
) -> io::Result<(Zeroizing<Vec<u8>>, [u8; 128])> {
    let pk = bounded(trusted_public, false, PK_LEN)?;
    let vk = verifying_key(&pk)?;
    let sig = bounded(signature, false, SIG_LEN)?;
    if sig.len() != SIG_LEN || &sig[..8] != SIG_MAGIC {
        return Err(invalid());
    }
    let sig = Signature::<MlDsa87>::try_from(&sig[8..]).map_err(|_| invalid())?;
    let p = bounded(packet, false, MAX_PACKET)?;
    let (m, digest) = manifest(object, &p, &pk)?;
    vk.verify(&m, &sig).map_err(|_| invalid())?;
    Ok((p, digest))
}

/// Verify the exact object bytes and packet against an independently trusted
/// sender key. This does not decrypt or prove that the sender knew the key.
pub fn verify(
    object: &Path,
    packet: &Path,
    signature: &Path,
    trusted_public: &Path,
) -> io::Result<()> {
    authenticated_packet(object, packet, signature, trusted_public)?;
    Ok(())
}

/// Verify the sender signature before decapsulation; unwrap precisely the
/// packet bytes that were verified. The object must remain immutable through
/// subsequent decryption. No freshness or replay protection.
pub fn unwrap_signed(
    object: &Path,
    packet: &Path,
    signature: &Path,
    trusted_public: &Path,
    recipient_secret: &Path,
    output: &Path,
) -> io::Result<()> {
    absent(output)?;
    let (p, _) = authenticated_packet(object, packet, signature, trusted_public)?;
    let secret = bounded(recipient_secret, true, 104)?;
    let env = hybrid::unwrap(&p, &secret)?;
    staged(output, |f| f.write_all(&env))
}

/// Verify sender before decapsulation, then authenticate and decrypt the exact
/// signed snapshot. No intermediate key file. The second pass is checked
/// against the first pass's authenticated digest before output publication.
/// Does not provide replay prevention or a hostile-directory guarantee.
pub fn open_signed(
    object: &Path,
    packet: &Path,
    signature: &Path,
    trusted_public: &Path,
    recipient_secret: &Path,
    output: &Path,
) -> io::Result<()> {
    absent(output)?;
    let (p, digest) = authenticated_packet(object, packet, signature, trusted_public)?;
    let secret = bounded(recipient_secret, true, 104)?;
    let env = hybrid::unwrap(&p, &secret)?;
    open_authenticated(object, output, &env, &packet_header(&p)?, &digest)
}

fn open_authenticated(
    object: &Path,
    output: &Path,
    envelope: &[u8],
    expected: &Header,
    digest: &[u8; 128],
) -> io::Result<()> {
    let f = regular(object, false)?;
    let len = f.metadata()?.len();
    let mut reader = HashReader::new(f);
    let mut key = Cursor::new(envelope);
    staged(output, |out| {
        let h = open_data(
            &mut reader,
            len,
            &mut key,
            envelope.len() as u64,
            Some(out),
            Some(expected.suite()),
        )?;
        if &h != expected || &reader.finish() != digest {
            return Err(invalid());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{container::seal_file, seal_record, Suite};
    use std::fs;

    #[test]
    fn changed_second_pass_valid_records_are_not_published() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let input = p.join("input");
        let object = p.join("object");
        let key = p.join("key");
        let output = p.join("output");
        fs::write(&input, b"first").unwrap();
        let h = seal_file(&input, &object, &key, Suite::FortressCSiv, 4096, None).unwrap();
        let env = fs::read(&key).unwrap();
        let mut reader = HashReader::new(regular(&object, false).unwrap());
        io::copy(&mut reader, &mut io::sink()).unwrap();
        let digest = reader.finish();
        let original = fs::read(&object).unwrap();
        let mut changed = original.clone();
        let mut plain = vec![0; 4096];
        plain[..5].copy_from_slice(b"mixed");
        let replacement = seal_record(&h, 1, &plain, &env[72..]).unwrap();
        changed[64 + 4096 + h.suite().tag_bytes()..].copy_from_slice(&replacement);
        fs::write(&object, &changed).unwrap();
        crate::container::verify_file(&object, &key, None).unwrap();
        assert!(open_authenticated(&object, &output, &env, &h, &digest).is_err());
        assert!(!output.exists());
        fs::write(&object, &original).unwrap();
        open_authenticated(&object, &output, &env, &h, &digest).unwrap();
        assert_eq!(fs::read(output).unwrap(), b"first");
    }
}
