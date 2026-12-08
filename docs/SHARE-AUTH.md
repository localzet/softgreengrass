# ABSOLUTE-THRESHOLD authenticated recovery (experimental)

Separate authentication extension; no change to SGG4SHR1 shares, SGG4KEY1 envelopes, or ciphertext. Trusted dealer must supply all original n shares from a consistent set, and must independently protect the private verifier file. This is not VSS or MPC. Authentication certifies the exact issued share bytes, not mathematical consistency of shares supplied by a malicious dealer.

## Encoding

Two files: public SGG4SAT1 (tags) and private SGG4SAK1 (verifier). Both have 160-byte prefixes: magic (8), canonical 112-byte share header with index zero (not a standalone share), fresh 32-byte public ticket ID, one byte (0 external entropy, 1 OS CSPRNG demo), seven zero reserved bytes. The remaining bytes are ordered by share index 1..n. Public body n*66 bytes, private body n*132 bytes. The verifier holds independent a,z in F_p for every share; p=2^521-1. Elements are unsigned canonical big-endian 66-byte values. Use fresh independent uniform field elements, by masking the top seven bits of each 66-byte sample and rejecting p. External entropy is separate from sharing and OTP entropy. A finite source must contain enough bytes for all samples including rejection; unused bytes must not be reused. Demo marker is not entropy certification.

Let P denote the complete public prefix (including SGG4SAT1), H_x the original 112-byte share header, and R_j the share body segment of exactly record_key_bytes for j=0..N. Encode P, H_x and each R_j separately as 64-byte chunks, right-zero-padding their respective last chunks. All component lengths are fixed by the trusted metadata, so this is injective for a fixed accepted geometry. For the resulting d chunks x_i, compute v=0; for each x_i update v=(v+x_i)*a mod p. Tag is (v+z) mod p. No constant message term. The public tags are one-time masked, not unkeyed hashes of secret shares.

## Ideal security

Given independent uniform z for each share, the public tag vector is uniform and independent of all share values, the original secret and all a values, conditional on public metadata. Thus the original subthreshold perfect-secrecy claim is preserved for passive adversaries without verifier secrets, assuming independent uniform sharing/OTP/authentication randomness. Verifier compromise plus public tags can leak information about the shares; this is outside the model. The verifier is trusted secret storage, not a threshold share.

For one fixed honest pair and one attempted substitution (possibly after observing all honest tags and shares), a remains uniform conditional on those observations if verifier secrets are inaccessible. A changed share transcript produces a nonzero polynomial difference with no constant term. Equating the candidate tag adds a constant difference; the resulting nonzero polynomial has degree <= d. There are at most d roots in F_p, so the probability is <= d/p. If the share is unchanged, only its exact honest tag succeeds. For one attempt against up to t shares, a union bound gives <= t*d/p (conservative), with d=ceil(160/64)+ceil(112/64)+(N+1)*ceil(record_key_bytes/64). For all allowed geometries d < 2^35, t <= 16, hence bound < 2^-481. This is an ideal classical verification-attempt bound, not a measured security level or a quantum-superposition proof. No public hash of unmasked secrets is introduced.

Recovery uses exact verified bytes in the same streaming pass, stages reconstructed keys privately, and publishes only after all selected tags and canonical field encodings pass. A single trusted durable registry burns the full ticket before processing untrusted tags/shares, including failed attempts. Use one registry for all copies; rollback or independent registries defeat the attempt limit. Reissue requires trusted original shares and new independent entropy. A crash can leave private staged data or consumed tickets; no secure erasure. The original OTP consumption registry is still separately mandatory. No fallback to unauthenticated recovery. Fixed-width field arithmetic uses fixed source-level loops and best-effort zeroization, not a machine-level constant-time or erasure guarantee; timing leakage, hostile filesystems, untrusted dealer, verifier compromise and physical access are excluded.

## CLI

```sh
sgg4 auth-shares --share a --share b --share c --tags tags.bin \
  --verifier private.auth --entropy-file independent-random.bin --trusted-dealer
mkdir -m 700 auth-ledger
sgg4 recover-authenticated --share a --share c --tags tags.bin \
  --verifier private.auth --registry auth-ledger --key recovered.key
```

The example assumes 2-of-3 sharing. The verifier must be privately transferred from the trusted dealer and remain secret. Public tags may travel with shares. The trust flag is an acknowledgment, not a provenance check. Use fresh tickets for each legitimate recovery. See Wegman and Carter, New hash functions and their use in authentication and set equality (1981), and the underlying ABSOLUTE proof.
