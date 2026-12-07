use sha2::{Digest, Sha512};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};
use softgreengrass::{open_record, seal_record, Header, Suite};
fn shake(label: &[u8], suffix: &[u8], len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(label);
    h.update(suffix);
    let mut out = vec![0; len];
    h.finalize_xof().read(&mut out);
    out
}
const HASHES:[&str;6]=[
"d7ae862b9286f8acaf6c05b719d5d45451959ad300dfb300f430c96c44bec6aa1ea57bd6881f27a4d2f68e96b3d00de29fea696aed925526225fa95e00542f48",
"6fe4e353fd9bd244eb169a999e516960fd8f262bd3532b5d7df1acec43707fe81dbe1b5f5aa07b71805a1e6d22d05601dae1e563142b97a0591e04e8a04c0169",
"54d68e21704cd95b1f80abb04b47cf06c33e9baa01cb1fca8382eb7c18bbf7a7f37055f5388a43c7411cec6604a23f5f2ec37f64b7bd67b58943d7b505f23269",
"e5f9bdb574a2e757939b2d3e386a4e8896df1349f142390d0802d3dfc891674c4e7eabf6a41921a2f419355c9c796360d447a4dbfea98bf321b111d9588fcbea",
"db40ef06e0a9f20c2ecf7bbfc0d08da8e0d03645afa3ba4b2467010678bf668a71ec43b55dcb1e99f0c47d3eb1a71b5d6db06b407323087549b96a8af8d071e9",
"0d010e23f2725f45c1856cd96cab214ccb81c6278285319fca895d534d563a39905c195c8863a534c90e01fe513f0e7ffa49586ec4b1f9ac6ff610a51823f6e8"];
#[test]
fn published_python_vectors() {
    for s in 1u8..=6 {
        let suite = Suite::try_from(s as u16).unwrap();
        let h = Header::new(suite, 4096, 2, std::array::from_fn(|i| i as u8)).unwrap();
        let mut obj = h.bytes().to_vec();
        assert_eq!(Header::parse(h.bytes()).unwrap(), h);
        for j in 0u8..3 {
            let k = if let Some(n) = suite.static_key_bytes() {
                shake(b"PUBLIC TEST KEY", &[s], n)
            } else {
                let t = suite.tag_bytes();
                let mut k = shake(b"PUBLIC TEST PAD", &[s, j], 4096);
                k.resize(4096 + 2 * t, 0);
                k[4096 + t - 1] = 11 + j;
                k[4096 + 2 * t - 1] = 99 + j;
                k
            };
            let mut m = vec![0; 4096];
            if j == 0 {
                m[7] = 3;
            } else if j == 1 {
                m[..3].copy_from_slice(b"abc");
            }
            let rec = seal_record(&h, j as u64, &m, &k).unwrap();
            assert_eq!(&open_record(&h, j as u64, &rec, &k).unwrap()[..], &m[..]);
            obj.extend(&rec);
            let mut tampered = rec.clone();
            tampered[0] ^= 1;
            assert!(open_record(&h, j as u64, &tampered, &k).is_err());
            tampered = rec.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(open_record(&h, j as u64, &tampered, &k).is_err());
            assert!(open_record(&h, j as u64, &rec[..rec.len() - 1], &k).is_err());
            assert!(open_record(&h, 3, &rec, &k).is_err());
            assert!(open_record(&h, j as u64, &rec, &k[..k.len() - 1]).is_err());
        }
        assert_eq!(obj.len() as u64, h.object_bytes());
        assert_eq!(
            hex::encode(Sha512::digest(&obj)),
            HASHES[(s - 1) as usize],
            "suite {s}"
        );
    }
}
#[test]
fn malformed_headers() {
    let h = Header::new(Suite::CoreSiv, 4096, 2, [0; 32]).unwrap();
    for i in [0, 8, 10, 12, 16, 56] {
        let mut raw = *h.bytes();
        raw[i] ^= 0xff;
        assert!(Header::parse(&raw).is_err());
    }
    for n in 0..64 {
        assert!(Header::parse(&h.bytes()[..n]).is_err());
    }
    assert!(Header::new(Suite::CoreSiv, 1, 1, [0; 32]).is_err());
    assert!(Header::new(Suite::CoreSiv, 4096, 1 << 20, [0; 32]).is_err());
}
