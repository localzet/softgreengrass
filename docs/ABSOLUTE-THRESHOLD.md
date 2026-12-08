# ABSOLUTE-THRESHOLD: trusted-dealer key-envelope sharing

This is a storage extension, not a new suite ID. Existing ABSOLUTE-255 and ABSOLUTE-521 ciphertext and key envelopes are unchanged. The dealer must already have the complete key envelope; reconstruction explicitly creates a private complete key file. No MPC, verifiable secret sharing, automatic destruction, or distributed OTP ledger is claimed.

## Format

All public geometry is visible. A share is a 112-byte header plus a body equal in length to the original secret key body (the original envelope minus its 72-byte public prefix).

| Offset | Length | Encoding |
|---:|---:|---|
| 0 | 8 | ASCII SGG4SHR1 |
| 8 | 64 | original canonical SGG4 header H |
| 72 | 32 | fresh public split-set identifier from OS RNG |
| 104 | 1 | threshold t |
| 105 | 1 | total n |
| 106 | 1 | nonzero index x, 1..n |
| 107 | 1 | demo marker 0 external entropy / 1 OS CSPRNG |
| 108 | 4 | zero |

Only ABSOLUTE suites accepted; 2 <= t <= n <= 16. Body length L=(N+1)*(B+2*field_encoding_bytes). Strict exact length, canonical H, unique indices, identical set metadata except index, and exactly t shares for reconstruction. The demo marker is untrusted metadata, not an entropy certification.

## Construction

Field GF(256) with AES polynomial x^8+x^4+x^3+x+1 (0x11b), bytes encode coefficients in the standard polynomial basis. Addition is XOR. Independently for each byte s of the secret key body, draw t-1 uniform bytes a_1,...,a_(t-1). Share x contains f(x)=s+sum a_i*x^i. Evaluation uses Horner's rule. Reconstruction uses Lagrange weights at zero, w_x=product_(y!=x) y/(x+y), and s=sum w_x*f(x). All operations in GF(256). Every coefficient including zero is allowed. External entropy file must have exactly (t-1)*L bytes; for each secret byte in envelope order consume t-1 consecutive coefficients in increasing degree. It must be independently uniform and secret, and never reused for any other sharing or pad generation. OS CSPRNG is explicitly demo, computational only.

## Information-theoretic proof

For any r<t distinct nonzero indices, fix s. The linear map from the t-1 coefficient bytes to the r observed share bytes has rank r: its first r columns are a Vandermonde matrix multiplied on the left by the invertible diagonal of nonzero evaluation points. Every observation has exactly 256^(t-1-r) preimages, independent of s. With uniform coefficients, the observed r-vector is uniform, regardless of s. Independent coefficient samples per byte imply that for the entire secret body K, I(K; shares_J | H, public split metadata)=0 for every fixed J with |J|<t. This holds for arbitrary secret distributions, including the canonical encoding of prime-field elements. Adaptive selection of distinct indices can be simulated by fresh uniform responses until the threshold if the selection depends only on the already observed shares and public metadata, not extra secret leakage.

Given the original ABSOLUTE model's perfect secrecy for its complete ciphertext including tags, independent sharing randomness makes the subthreshold shares jointly independent of (M,C,K) conditioned on public parameters, so I(M; C, shares_J | public)=0. This is a mathematical statement under the joint entropy, trusted dealer, passive exposure and no-reuse assumptions. It is not a guarantee about OS memory, physical devices or side channels. At t shares, interpolation reconstructs the full body exactly; confidentiality of that body against that coalition is gone.

## Authentication and lifecycle limits

Shamir sharing alone provides no authenticity. A maliciously modified share can change the recovered OTP pad without changing authentication keys. Canonical field encoding and metadata validation do not detect this in general. Even successful verification of an ABSOLUTE ciphertext is not a commitment to the OTP pad. The caller must independently authenticate each share and its intended set identity, e.g. through trusted physical custody; no unkeyed public checksum of the secret is added, since this would leak information in the information-theoretic model. Do not accept hostile shares. The CLI requires explicit --trusted-shares acknowledgment, which cannot verify provenance.

Split does not delete the original key, and recovery creates a full copy. The dealer and reconstruction machine are trusted endpoints. Temporary share files are mode 0600; outputs are individually published without overwrite, but publication across multiple directories is not an atomic transaction. A failure may leave a partial set; do not retry using the same entropy. No secure deletion or protection against copied or rolled-back ledgers is claimed. All recovered envelopes preserve the original H/object ID and must use the same trusted durable registry for seal-prepared. Never use a recovered key to encrypt a second object. Public set ID is not a new OTP ID. Resharing the same key with fresh coefficients does not protect against a coalition that already recovered the key or has access to the dealer's original.

## Example (trusted POSIX paths)

Prepare the original ABSOLUTE key with independently uniform pad entropy, then allocate separate independent coefficient entropy of exactly (t-1)*(key file size-72) bytes. For a 3-of-5 split:

```sh
sgg4 split-absolute --key once.key --threshold 3 --entropy-file coefficients.bin \
  --share store1/part --share store2/part --share store3/part \
  --share store4/part --share store5/part
sgg4 recover-absolute --key recovered.key --trusted-shares \
  --share store1/part --share store3/part --share store5/part
```

All input secret files must be private. Keep shares on independently protected storage; five directories on one host do not establish independence. Original ciphertext remains unchanged. Explicit --os-random-demo is available for tests only.

Reference: A. Shamir, How to Share a Secret, Communications of the ACM 22(11), 1979, pp. 612–613, DOI 10.1145/359168.359176.
