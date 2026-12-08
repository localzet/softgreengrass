# MULTIVERSE / SGG3-PQ-1

Independent static format from the author's article "Post-Quantum Cryptography of Multiple Interpretations", normative suite 1 and published deterministic vector. This is not a tenth SGG4 suite. SGG4 profiles, shares and HYBRID-PQ v1 packets are unchanged and do not accept these roots.

All integer fields are unsigned big endian. Header H is 96 bytes: ASCII SGGRASS3 (8), version 3 (u16), suite 1 (u16), L (u16, 1..16), zero flags (u16), B (u32, powers of two 4096..4194304), N (u64, 1..1048576), 64-byte fresh random salt, four reserved zero bytes. S=320+N*(B+128); F=96+L*S; slot i starts at 96+i*S. The geometry is public. Capacity per slot is B*N.

Context P is UTF-8 NFC, at most 2^20 bytes AFTER normalization; whitespace and BOM are not stripped. D=SHA3-512(P)||SHA512(P); E_i=H||u16(i)||D. Each root is exactly 128 bytes, two independent 64-byte secrets a,b. Generate fresh roots and reject repeated halves within one container. No password-only mode.

A(d,x,n)=KMAC256(a, ASCII SGG3||u8(d)||x, 8*n output bits, customization SGG3). B(d,x)=HMAC-SHA-512(b, ASCII SGG3||u8(d)||x). Locator V=A(1,E,64)||B(1,E). For kind 0, j=0, n=64 (metadata), or kind 1, j=0..N-1, n=B (data), R=E||u8(kind)||u64(j)||u32(n)||V (367 bytes). C=M XOR A(2,R,n) XOR first_n(concat B(2,R||u32(counter)) for counter from zero). Record=C||A(3,R||C,64)||B(3,R||C). The KMAC output is fixed-length for the entire record, not KMACXOF or SGG4's segmented stream.

Slot=V||metadata record||N data records. Metadata plaintext is u64(actual length)||56 random bytes; data plaintext is message followed by random padding. Cover slots are fully written random bytes. Slot assignment is a uniform random injection by rejection-sampled Fisher-Yates permutation. A separate fresh salt and fresh root files are generated on every seal. No in-place changes.

Open validates exact header and full file length, scans every locator and requires exactly one match, authenticates metadata and every data record of the selected slot including padding, and publishes only the authenticated message length. Both halves of each tag are compared together before decryption. Corruption of a different slot can be undetected; no claim of global integrity. No secret count, slot index, or names are returned by inspect (public geometry only).

## CLI

```sh
sgg4 mv-seal archive.sgg --slots 4 --block 65536 --blocks 100 \
  --source first.bin --key first.key \
  --source second.bin --key second.key --context 'public context'
sgg4 mv-open archive.sgg first-restored.bin --key first.key --context 'public context'
sgg4 mv-verify archive.sgg --key second.key --context 'public context'
sgg4 mv-inspect archive.sgg
```

Source and root-output lists correspond by order. Roots are newly generated private files, not user-supplied secrets. CLI context is public and subject to OS argument limits; Rust API accepts a string up to the specified normalized size. Existing output paths are rejected. An empty source/key list makes an all-cover object. File API uses trusted local POSIX paths and assumes sources are immutable throughout the operation. Key files are published before the container; failed seal may leave orphan keys, which must not be reused. Private temporary plaintext can remain after a crash. No secure deletion or hostile-directory guarantee.

## Scope of security

The source article's static occupancy and selective-opening arguments are conditional on independent PRF and random-generator assumptions. A disclosed root opens its own representation; other occupied slots aim to look like cover. Revealing one branch exposes its locator half and may reveal occupancy even if message confidentiality survives. The independent public locator halves are offline verifiers. 1024 bits of secret material and 1024-bit tags do not establish that level of security. No claim of global key commitment, true-versus-decoy identification, coercion resistance, perfect secrecy, full IND-CCA/Q2 security, multi-snapshot security, rollback resistance, traffic-analysis protection or audited side-channel behavior. This code does not establish a formal reduction for the implementation.

The public 9184-byte article fixture uses deterministic keys, metadata, zero padding and a zero cover exclusively for testing. Its exact whole-container SHA-512 digest is tested independently of generated roots. Real cover and padding use OS CSPRNG. No production recommendation.
