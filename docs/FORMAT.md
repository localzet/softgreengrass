# SGG4 interoperable research format

This document records the existing format implemented by the published Python reference and the Rust port. It is not a new suite or a claim of production security. An incompatible encoding or cryptographic change requires a new format or suite identifier. All integers below are unsigned big endian. B denotes bytes per plaintext record.

## Header (64 bytes)

| Offset | Bytes | Value |
|---:|---:|---|
| 0 | 8 | ASCII SGGRASS4 |
| 8 | 2 | Suite ID |
| 10 | 2 | Zero |
| 12 | 4 | B in {4096,65536,1048576} |
| 16 | 8 | N, 1 <= N < 2^20 |
| 24 | 32 | Object identifier |
| 56 | 8 | Zero |

The suite, geometry and identifier are public. The identifier must be fresh when creating an object. The file API independently generates a new computational key for each object.

| ID | Name | Computational key bytes | Tag bytes |
|---:|---|---:|---:|
| 1 | CORE-SIV | 32 | 16 |
| 2 | FORTRESS-2 | 256 | 128 |
| 3 | ABSOLUTE-521 | per-record | 66 |
| 4 | FORTRESS-3 | 320 | 144 |
| 5 | CORE-STREAM | 32 | 16 |
| 6 | ABSOLUTE-255 | per-record | 32 |
| 7 | FORTRESS-C (experimental extension) | 320 | 272 |
| 8 | FORTRESS-SIV (experimental extension) | 288 | 80 |
| 9 | FORTRESS-C-SIV (experimental extension) | 288 | 208 |

The object is exactly H || R_0 || ... || R_N. For suites 1–7 each record is B ciphertext bytes followed by its fixed-size tag. Suite 8 instead uses B+64 outer ciphertext bytes followed by a 16-byte outer tag; the 80-byte table entry is total record overhead, not a single 640-bit MAC. Suite 9 adds 128 commitment bytes to the suite 8 construction with its own header; its 208-byte entry is also total overhead. Total bytes = 64 + (N+1)*(B+tag_bytes). Plaintext capacity = B*N. Metadata record zero is u64(payload_length) followed by B-8 zero bytes. Data records 1 through N contain the payload followed by zero padding. Authenticate all records, check canonical padding and bounds, and reject trailing bytes before publishing the output.

## Record domains

Let D_j = H || u64(j), 0 <= j <= N. AEAD nonce = zero[4] || u64(j). AEAD associated data = D_j. CORE-SIV uses AES-256-GCM-SIV; CORE-STREAM uses ChaCha20-Poly1305. The latter requires unique nonces per key, as does the FORTRESS stream construction.

FORTRESS key layout, with half-open byte ranges:
- [0,64): KMAC256 stream key.
- [64,128): HMAC-SHA-512 stream key.
- [128,192): KMAC256 tag key.
- [192,256): HMAC-SHA-512 tag key.
- FORTRESS-3 additionally [256,288): AES-256-CTR key; [288,320): AES-256-CMAC key.

KMAC256 uses customization string ASCII SGG4 and standard fixed-output KMAC, not KMACXOF. For each stream segment i starting at zero, input is byte 0x01 || D_j || u32(i). KMAC segments are 4096 bytes; HMAC-SHA-512 segments are 64 bytes. Concatenate each branch's segments to B bytes; XOR with plaintext. FORTRESS-3 also XORs the AES-CTR stream whose initial counter block is u64(j) || zero[8], incremented big endian. A fresh AES key per object is essential because the AES counter omits H.

The tag transcript is byte 0x02 || D_j || ciphertext. Tags are KMAC256 (64 bytes) || HMAC-SHA-512 (64 bytes), followed by AES-CMAC (16 bytes) only for FORTRESS-3. Verify every tag before decrypting. The concatenated lengths do not establish an equal number of bits of security or key commitment.

## FORTRESS-C (suite 7)

Suite 7 uses the FORTRESS-3 stream and base MAC algorithms with its own header and suite ID. Append the two commitments defined in [FORTRESS-C.md](FORTRESS-C.md) to the 144-byte base tag. Key envelope body remains 320 bytes. The entire 272-byte tag is checked before decryption. Existing suite encodings and vectors are unchanged.

## FORTRESS-SIV (suite 8)

See [FORTRESS-SIV.md](FORTRESS-SIV.md) for the exact synthetic-IV, inner stream and outer AEAD encoding. The 288-byte key body is independent of the legacy FORTRESS key layout. The outer AEAD must authenticate before the inner plaintext is reconstructed; its synthetic IV must then verify before any plaintext is returned. Existing suite encodings and vectors are unchanged.

## FORTRESS-C-SIV (suite 9)

See [FORTRESS-C-SIV.md](FORTRESS-C-SIV.md). Use the suite 8 algorithms with the suite 9 header, then append SHA-512 and SHA3-512 commitments to the full outer record, header/index and all 288 key bytes. Verify the complete commitment before outer AEAD decryption and inner SIV validation. No existing suite is changed.

## ABSOLUTE

For each record independently sample a uniform B-byte pad and two independent uniform elements a,z of the prime field. Encrypt by XOR with the pad. For ABSOLUTE-521, p=2^521-1, chunk width w=64, canonical field encoding length t=66. For ABSOLUTE-255, p=2^255-19, w=31, t=32. Split D_j || ciphertext into w-byte chunks, right-zero-padding the last chunk. Interpret chunks as nonnegative big-endian integers x_i. Starting at v=0, iterate v=(v+x_i)*a mod p. Tag is the t-byte encoding of (v+z) mod p. Reject field values >=p; zero is a valid sampled field element.

Every pad and field pair must be used for encryption once only. Genuine perfect secrecy requires fresh independent uniform entropy, not merely a deterministic expansion from a short secret. The implementation uses fixed-width field arithmetic with fixed source-level loops; see [FIXED-FIELD.md](FIXED-FIELD.md) for limitations. Authentication does not commit to the pad: changing an encryption pad while keeping a,z can change the recovered plaintext without changing the tag. A public header reveals the geometry. A separate trusted key envelope is required.

## External key envelope

ASCII SGG4KEY1 || H || key material. The header must exactly match the object's header. For computational suites the body is exactly the static key bytes in the table. For ABSOLUTE the body is (pad_j || a_j || z_j) for j=0..N, a_j and z_j encoded in t bytes. Total key size is 72+key_bytes or 72+(N+1)*(B+2t). Reject extra bytes. The envelope is secret, not encrypted by the format.

The trusted single local OTP ledger persists a marker named by the hex object identifier before encryption; it cannot protect against copying raw entropy, regenerating envelopes from the same raw entropy, rollback, or another independent ledger. Do not reuse entropy files. No whole-system deniability, rollback resistance, KEM, constant-time arithmetic or secure erasure is specified here. Suites 7 and 9 have separate conditional record commitment claims; the original six suites and suite 8 have no such claim.

## Verification

The six published deterministic container SHA-512 digests are retained in tests/vectors.rs. tests/interop.py independently implements the record equations with Python cryptography and OpenSSL 3 KMAC, exercising both file-level directions across every supported block size. Test secrets are disposable and must never protect real data.

## Optional key storage extension

[ABSOLUTE-THRESHOLD](ABSOLUTE-THRESHOLD.md) splits the secret body of existing ABSOLUTE key envelopes into a separate share format. It does not change any suite or container encoding.
