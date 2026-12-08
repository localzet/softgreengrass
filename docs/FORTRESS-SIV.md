# FORTRESS-SIV (suite 8): experimental misuse-resistant records

## Objective

The original FORTRESS streams repeat when the same key, header and index are reused. For such a pair, C1 XOR C2 = M1 XOR M2. Suite 8 replaces this record construction with an inner synthetic-IV transform and independent outer AES-256-GCM-SIV (RFC 8452). It is not a standardized new AEAD or a production recommendation. The file API still generates fresh keys per object. This profile is a separate suite, not a silent change to FORTRESS-2, FORTRESS-3 or FORTRESS-C.

## Encoding

H is the existing 64-byte header including suite identifier 8; j is a valid record index; D=H||u64(j); n=zero[4]||u64(j). The fixed plaintext record M is B bytes. All components of the 288-byte root key are independently uniform in the computational model:

| Range | Purpose |
|---|---|
| 0..64 | KMAC256 synthetic-IV key A |
| 64..128 | HMAC-SHA-512 synthetic-IV key B |
| 128..192 | KMAC256 stream key P |
| 192..256 | HMAC-SHA-512 stream key Q |
| 256..288 | AES-256-GCM-SIV outer key W |

KMAC uses fixed-output KMAC256 and customization ASCII SGG4. The independent synthetic-IV functions have 64-byte outputs:

S = KMAC256(A, 0x10||D||M, 64 bytes) XOR HMAC-SHA-512(B, 0x10||D||M).

Let X be concatenated 4096-byte KMAC outputs over 0x11||D||S||u32(i) under P for i=0..B/4096-1. Let Y be concatenated 64-byte HMAC outputs over 0x12||D||S||u32(i) under Q for i=0..B/64-1. Define C=M XOR X XOR Y. The record is AES-256-GCM-SIV.Encrypt(W,n,C||S,AAD=D), including its 16-byte tag. Length B+80. The synthetic IV is encrypted by the outer layer, not a public independent MAC. Key envelope: ASCII SGG4KEY1||H||288 key bytes. Metadata, canonical padding, record count and atomic publication follow FORMAT.md.

Open: authenticate and decrypt the outer AEAD, split C and S, reconstruct M using the stream domains, recompute S from M and D, compare all 64 bytes using constant-time equality. Do not return or publish plaintext unless both checks pass. Buffer erasure is best effort, not a side-channel guarantee.

## Classical ideal-function analysis

Model the two synthetic-IV functions and two stream functions as independent random functions with the specified output lengths, under independent secret keys. Equivalently for the ideal XOR combination, one independent random function in each of the two groups suffices if the other function is fixed independently of that random function. This is not a claim about arbitrary malicious correlated replacements or key compromise.

For q distinct (D,M) encryption inputs, the synthetic values are independent uniform 512-bit strings. By the union bound, Pr[any S collision] <= q(q-1)/2^513. Distinct tuples (D,S,i) select fresh random stream segments on the no-collision event. Thus for encryption-only observations of the inner records (C,S), replacing distinct inputs by independent uniform outputs except repeated-input consistency costs at most this collision term in the ideal model. Fixed record sizes and injective domain encodings are required. Repeated (D,M) inputs necessarily give identical inner outputs. For concrete primitives, a hybrid requires adding appropriate independent-key PRF advantages for the four function families, with actual call counts and lengths; no concrete quantum number is established here.

For inner integrity with only an encryption oracle and a single fresh forgery attempt (D,C,S), replace the functions as above. If D and S reuse an encryption transcript, a distinct C decodes to a different M. Otherwise the stream is fresh; a candidate accepted only if its synthetic value matches. For a previously unqueried (D,M), this check has probability 2^-512 in the ideal model conditional on the observed transcript before verification (up to collision-conditioning corrections). If the reconstructed (D,M) was queried, its synthetic value is already fixed, and acceptance requires exactly the original deterministic (C,S) for that context. This is a proof sketch for a restricted game; adaptive verification, inner decryption-oracle simulation and concrete reductions remain open. It is not an end-to-end INT-CTXT theorem.

Separately, when the outer key is independent and secret, the outer layer is an ordinary AES-256-GCM-SIV invocation on deterministic inner messages. Its published misuse-resistant AEAD security is subject to RFC 8452 bounds, including limits on message size, repetitions and usage. Distinct inner messages correspond injectively to distinct plaintexts for fixed D and inner keys (the inner decryption is deterministic). A privacy reduction using the outer layer may generate the inner keys itself and feed the transformed messages to the outer challenge oracle. This does not justify summing security levels. If the outer key is exposed, the inner layer is the residual research construction above. Do not infer security from the 80-byte expansion: the outer tag is 128 bits; the 512-bit inner value has different semantics.

## Misuse boundaries

Repeated (H,j,M,K) leaks equality by design. Repeated H/key across changed objects also enables authenticated splicing of old records at the same index and rollback of old data: record misuse resistance does not authenticate a unique whole-object revision. Do not intentionally reuse object keys, identifiers or nonces. No key commitment (unlike suite 7), adaptive partial-compromise proof, multi-user concrete bound, formal machine verification or quantum-superposition oracle proof is claimed. KMAC and HMAC are independently keyed but real primitives are not literally random functions. A future committing-SIV suite must be assigned its own ID and analyzed with the extra public leakage.

## Verification

Rust tests reproduce the XOR leakage of legacy FORTRESS-3 under repeated context; exercise the new suite at a deliberately repeated context with different messages; check deterministic equality leakage, index/header binding and every key component; and create valid outer ciphertext with corrupted inner data or synthetic value, which must be rejected. Python/OpenSSL and Rust compare entire objects at all supported block sizes. These regression tests do not prove security.

## References

- RFC 8452, AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption, https://www.rfc-editor.org/rfc/rfc8452.html
- RFC 5297, Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES), https://www.rfc-editor.org/rfc/rfc5297.html
- P. Rogaway, T. Shrimpton, Deterministic Authenticated-Encryption: A Provable-Security Treatment of the Key-Wrap Problem, EUROCRYPT 2006, https://eprint.iacr.org/2006/221
- RFC 9771, Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms, https://www.rfc-editor.org/rfc/rfc9771.html
