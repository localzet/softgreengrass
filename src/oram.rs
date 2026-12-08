//! Bounded experimental Path ORAM with volatile trusted client state.
//! External observer sees bucket addresses and fixed-length ciphertexts.
//! No persistent recovery, recursion, local side-channel or active privacy claim.
use aes_gcm_siv::{
    aead::{Aead, KeyInit, Payload},
    Aes256GcmSiv,
};
use std::io;
use zeroize::Zeroizing;

const Z: usize = 5;
const MAX_BLOCKS: usize = 4096;
const DOMAIN: &[u8] = b"SGG4/PATH-ORAM/v1\0";

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "ORAM operation failed")
}

fn random(out: &mut [u8]) -> io::Result<()> {
    getrandom::getrandom(out).map_err(|_| invalid())
}

/// A store must return one exact bucket and must not observe client memory.
/// A failed operation permanently poisons the client. No recovery protocol.
pub trait BucketStore {
    fn read_bucket(&mut self, index: usize) -> io::Result<Vec<u8>>;
    fn write_bucket(&mut self, index: usize, bytes: &[u8]) -> io::Result<()>;
}

/// Simple in-memory reference backend; not an external storage deployment.
#[derive(Default)]
pub struct MemoryStore {
    buckets: Vec<Vec<u8>>,
}

impl BucketStore for MemoryStore {
    fn read_bucket(&mut self, index: usize) -> io::Result<Vec<u8>> {
        self.buckets.get(index).cloned().ok_or_else(invalid)
    }
    fn write_bucket(&mut self, index: usize, bytes: &[u8]) -> io::Result<()> {
        if index == self.buckets.len() {
            self.buckets.push(bytes.to_vec());
        } else {
            *self.buckets.get_mut(index).ok_or_else(invalid)? = bytes.to_vec();
        }
        Ok(())
    }
}

struct Block {
    id: usize,
    bytes: Zeroizing<Vec<u8>>,
}

/// Client holds O(N) trusted state (including per-bucket freshness counters).
/// Reads of unwritten addresses return all zero bytes.
pub struct Oram<S: BucketStore> {
    store: S,
    key: Zeroizing<[u8; 32]>,
    positions: Vec<usize>,
    present: Vec<bool>,
    epochs: Vec<u64>,
    stash: Vec<Block>,
    blocks: usize,
    bytes: usize,
    stash_limit: usize,
    poisoned: bool,
}

impl<S: BucketStore> Oram<S> {
    /// Initialize a fresh store, overwriting every bucket in public order.
    /// Geometry: power-of-two logical blocks 2..4096, block size 32..4096.
    /// Stash bound counts blocks remaining after eviction.
    pub fn new(store: S, blocks: usize, bytes: usize, stash_limit: usize) -> io::Result<Self> {
        if !(2..=MAX_BLOCKS).contains(&blocks)
            || !blocks.is_power_of_two()
            || !(32..=4096).contains(&bytes)
            || !(1..=MAX_BLOCKS).contains(&stash_limit)
        {
            return Err(invalid());
        }
        let mut key = Zeroizing::new([0; 32]);
        random(&mut key[..])?;
        let mut positions = Vec::with_capacity(blocks);
        for _ in 0..blocks {
            positions.push(Self::random_leaf(blocks)?);
        }
        let mut client = Self {
            store,
            key,
            positions,
            present: vec![false; blocks],
            epochs: vec![0; 2 * blocks - 1],
            stash: Vec::new(),
            blocks,
            bytes,
            stash_limit,
            poisoned: false,
        };
        let empty = Zeroizing::new(vec![0; client.bucket_plain_bytes()]);
        for i in 0..client.epochs.len() {
            let ct = client.encrypt(i, &empty)?;
            client.store.write_bucket(i, &ct)?;
        }
        Ok(client)
    }

    pub fn bucket_cipher_bytes(&self) -> usize {
        self.bucket_plain_bytes() + 16
    }

    pub fn path_buckets(&self) -> usize {
        self.blocks.ilog2() as usize + 1
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    fn bucket_plain_bytes(&self) -> usize {
        Z * (4 + self.bytes)
    }

    fn random_leaf(blocks: usize) -> io::Result<usize> {
        let mut b = [0; 4];
        random(&mut b)?;
        Ok(u32::from_be_bytes(b) as usize & (blocks - 1))
    }

    // Heap indices: root 0, leaves N-1..2N-2.
    fn path(&self, leaf: usize) -> Vec<usize> {
        let mut index = self.blocks - 1 + leaf;
        let mut result = vec![index];
        while index != 0 {
            index = (index - 1) / 2;
            result.push(index);
        }
        result.reverse();
        result
    }

    fn belongs(&self, leaf: usize, bucket: usize) -> bool {
        let mut i = self.blocks - 1 + leaf;
        loop {
            if i == bucket {
                return true;
            }
            if i == 0 {
                return false;
            }
            i = (i - 1) / 2;
        }
    }

    fn binding(&self, index: usize) -> ([u8; 12], Vec<u8>) {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&(index as u32).to_be_bytes());
        nonce[4..].copy_from_slice(&self.epochs[index].to_be_bytes());
        let mut aad = DOMAIN.to_vec();
        aad.extend_from_slice(&(self.blocks as u32).to_be_bytes());
        aad.extend_from_slice(&(self.bytes as u32).to_be_bytes());
        aad.extend_from_slice(&nonce);
        (nonce, aad)
    }

    fn encrypt(&self, index: usize, plain: &[u8]) -> io::Result<Vec<u8>> {
        let (nonce, aad) = self.binding(index);
        Aes256GcmSiv::new_from_slice(&self.key[..])
            .map_err(|_| invalid())?
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| invalid())
    }

    fn decrypt(&self, index: usize, ct: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        if ct.len() != self.bucket_cipher_bytes() {
            return Err(invalid());
        }
        let (nonce, aad) = self.binding(index);
        let plain = Aes256GcmSiv::new_from_slice(&self.key[..])
            .map_err(|_| invalid())?
            .decrypt((&nonce).into(), Payload { msg: ct, aad: &aad })
            .map_err(|_| invalid())?;
        Ok(Zeroizing::new(plain))
    }

    /// Return the previous block; reading and writing use the same path I/O.
    /// Invalid public arguments do not consume an access. Any internal or
    /// storage failure does, and permanently invalidates the volatile client.
    pub fn access(
        &mut self,
        id: usize,
        replacement: Option<&[u8]>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        if self.poisoned || id >= self.blocks || replacement.is_some_and(|b| b.len() != self.bytes)
        {
            return Err(invalid());
        }
        self.poisoned = true;
        let result = self.access_inner(id, replacement)?;
        self.poisoned = false;
        Ok(result)
    }

    fn access_inner(
        &mut self,
        id: usize,
        replacement: Option<&[u8]>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let path = self.path(self.positions[id]);
        let new_leaf = Self::random_leaf(self.blocks)?;
        let mut seen = vec![false; self.blocks];
        for b in &self.stash {
            if seen[b.id] {
                return Err(invalid());
            }
            seen[b.id] = true;
        }
        // Every successful access reads every bucket on the old path.
        for &index in &path {
            let ct = self.store.read_bucket(index)?;
            let plain = self.decrypt(index, &ct)?;
            for slot in plain.chunks_exact(4 + self.bytes) {
                let code = u32::from_be_bytes(slot[..4].try_into().map_err(|_| invalid())?);
                if code == 0 {
                    if slot[4..].iter().any(|&v| v != 0) {
                        return Err(invalid());
                    }
                    continue;
                }
                let bid = (code - 1) as usize;
                if bid >= self.blocks
                    || !self.present[bid]
                    || seen[bid]
                    || !self.belongs(self.positions[bid], index)
                {
                    return Err(invalid());
                }
                seen[bid] = true;
                self.stash.push(Block {
                    id: bid,
                    bytes: Zeroizing::new(slot[4..].to_vec()),
                });
            }
        }
        if seen[id] != self.present[id] {
            return Err(invalid());
        }
        let offset = match self.stash.iter().position(|b| b.id == id) {
            Some(i) => i,
            None => {
                self.stash.push(Block {
                    id,
                    bytes: Zeroizing::new(vec![0; self.bytes]),
                });
                self.present[id] = true;
                self.stash.len() - 1
            }
        };
        let old = Zeroizing::new(self.stash[offset].bytes.to_vec());
        if let Some(data) = replacement {
            self.stash[offset].bytes.copy_from_slice(data);
        }
        self.positions[id] = new_leaf;
        // Deepest-first greedy eviction. Dummy slots fill every bucket.
        let mut writes = Vec::with_capacity(path.len());
        for &index in path.iter().rev() {
            let mut plain = Zeroizing::new(vec![0; self.bucket_plain_bytes()]);
            for slot in plain.chunks_exact_mut(4 + self.bytes) {
                let candidate = self
                    .stash
                    .iter()
                    .position(|b| self.belongs(self.positions[b.id], index));
                if let Some(i) = candidate {
                    let b = self.stash.swap_remove(i);
                    slot[..4].copy_from_slice(&((b.id + 1) as u32).to_be_bytes());
                    slot[4..].copy_from_slice(&b.bytes);
                }
            }
            self.epochs[index] = self.epochs[index].checked_add(1).ok_or_else(invalid)?;
            writes.push((index, self.encrypt(index, &plain)?));
        }
        if self.stash.len() > self.stash_limit {
            return Err(invalid());
        }
        // Root-to-leaf external write order, independent of operation type.
        for (index, ct) in writes.into_iter().rev() {
            self.store.write_bucket(index, &ct)?;
        }
        Ok(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Trace {
        data: MemoryStore,
        io: Vec<(bool, usize, usize)>,
        fail_write: bool,
    }

    impl BucketStore for Trace {
        fn read_bucket(&mut self, i: usize) -> io::Result<Vec<u8>> {
            let b = self.data.read_bucket(i)?;
            self.io.push((false, i, b.len()));
            Ok(b)
        }
        fn write_bucket(&mut self, i: usize, b: &[u8]) -> io::Result<()> {
            self.io.push((true, i, b.len()));
            if self.fail_write {
                return Err(invalid());
            }
            self.data.write_bucket(i, b)
        }
    }

    #[test]
    fn fixed_trace_and_reference_model() {
        let mut o = Oram::new(Trace::default(), 64, 64, 128).unwrap();
        let mut model = [[0u8; 64]; 64];
        let count = o.path_buckets();
        let size = o.bucket_cipher_bytes();
        assert_eq!(o.store.io.len(), 127);
        for i in 0..1024 {
            let id = (i * 17 + i / 3) % 64;
            let data = [i as u8; 64];
            let replacement = (i % 3 != 0).then_some(&data[..]);
            o.store.io.clear();
            let old = o.access(id, replacement).unwrap();
            assert_eq!(&old[..], &model[id]);
            if replacement.is_some() {
                model[id] = data;
            }
            let trace = &o.store.io;
            assert_eq!(trace.len(), 2 * count);
            assert_eq!(trace[0], (false, 0, size));
            for j in 0..count {
                assert_eq!(trace[j].2, size);
                assert!(!trace[j].0);
                assert_eq!(trace[j + count], (true, trace[j].1, size));
                if j != 0 {
                    assert_eq!((trace[j].1 - 1) / 2, trace[j - 1].1);
                }
            }
        }
        for (id, value) in model.iter().enumerate() {
            assert_eq!(&o.access(id, None).unwrap()[..], value);
        }
    }

    #[test]
    fn replay_tamper_and_failed_write_poison_client() {
        let mut o = Oram::new(Trace::default(), 8, 32, 16).unwrap();
        let stale = o.store.data.buckets[0].clone();
        o.access(0, Some(&[7; 32])).unwrap();
        assert_ne!(stale, o.store.data.buckets[0]);
        o.store.data.buckets[0] = stale;
        assert!(o.access(1, None).is_err());
        assert!(o.poisoned());
        assert!(o.access(0, None).is_err());

        let mut o = Oram::new(Trace::default(), 8, 32, 16).unwrap();
        o.store.data.buckets[0][0] ^= 1;
        assert!(o.access(0, None).is_err());
        assert!(o.poisoned());

        let mut o = Oram::new(Trace::default(), 8, 32, 16).unwrap();
        o.store.data.buckets[0] = o.store.data.buckets[1].clone();
        assert!(o.access(0, None).is_err());
        assert!(o.poisoned());

        let mut o = Oram::new(Trace::default(), 8, 32, 16).unwrap();
        assert!(o.access(8, None).is_err());
        assert!(!o.poisoned());
        o.store.fail_write = true;
        assert!(o.access(0, None).is_err());
        assert!(o.poisoned());
        assert!(o.access(0, None).is_err());
    }
}
