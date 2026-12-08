//! Shared streaming digest of exactly the bytes returned by Read.
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use std::io::{self, Read};

pub(crate) struct HashReader<R> {
    inner: R,
    a: Sha512,
    b: Sha3_512,
}
impl<R: Read> HashReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            a: Sha512::new(),
            b: Sha3_512::new(),
        }
    }

    pub(crate) fn finish(self) -> [u8; 128] {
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

