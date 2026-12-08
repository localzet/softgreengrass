# Quantitative security accounting (restricted research models)

This document gives exact counts and selected upper-bound terms, not a complete
security reduction or a safe-use recommendation. A format maximum is not a
validated cryptographic usage limit. No real security bits are inferred from
key bytes, tag bytes, field width or an ideal exponent. The implementation and
wire formats are unchanged.

## Geometry and query accounting

SGG4 permits B=4096,65536,1048576 bytes and 1<=N<2^20 payload records.
Let r=N+1 include the metadata record. At the maximum r=2^20 and payload
capacity is 2^40-2^20 bytes. Encryption accounting for one fresh object/key:

| Term | Formula | Max |
|---|---:|---:|
| KMAC stream calls per stream key (FORTRESS or SIV) | r B/4096 | 2^28 |
| HMAC stream calls per stream key | r B/64 | 2^34 |
| AES-CTR blocks per FORTRESS-3/C stream key | r B/16 | 2^36 |
| MAC calls per independent tag key (FORTRESS) | r | 2^20 |
| Synthetic-IV calls per SIV key | r | 2^20 |
| AEAD calls per outer key | r | 2^20 |
| SIV outer plaintext per call | B+64 | 1048640 |

These are encryption-side counts only. Verification, repeated opens,
failed attempts, multiple users/objects and adversarial queries need their
own accounting in any concrete reduction. All computational object keys must
remain fresh. No automatic retry budget or rate limiter is added.

## ABSOLUTE: classical information-theoretic substitution

For one record, transcript D||C has B+72 bytes, so d=ceil((B+72)/w).
p=2^255-19 and w=31 or p=2^521-1 and w=64. With one authentic pair per
secret, independently uniform a,z, inaccessible keys and no leakage,
a modified ciphertext/tag pair gives a nonzero polynomial of degree at most d
in a. Uniform z hides a given the honest tag. At most d roots yield a match.
An unchanged ciphertext with changed canonical tag is rejected. The ideal
first-success union bound for at most v candidate record substitutions is
min(1,v*d/p); for adaptive classical attempts consider the sequence along
the all-rejected branch until first success. Honest replays and pad
substitution in a trusted key envelope are not this forgery game. A file
attempt may involve several records: count actual candidate record checks,
not merely files. For v=2^32 at B=1 MiB, d=33828 or 16386 respectively.
Exact arithmetic gives <2^-207 for F255 and <2^-474 for F521. Perfect passive
secrecy is a separate ideal property requiring truly independent uniform pads;
OS CSPRNG demo does not meet it. If the joint actual entropy distribution has
statistical distance delta from the ideal, an event probability can increase
by delta (for indistinguishability between two message experiments use 2delta).
No delta is established by this implementation.

## SHARE-AUTH: one ticket, not a reusable MAC

d=ceil(160/64)+ceil(112/64)+r*ceil((B+2t)/64), where t is the ABSOLUTE field
encoding width (32 or 66 bytes). The share authentication field is always
F_(2^521-1). For threshold h<=16, one recovery attempt has conservative
ideal union bound h*d/(2^521-1). At maximal geometry and t=66,
d=5+2^20*16387. The documented <2^-481 bound is verified with integer
comparisons. It presumes secret independent verifier, trusted dealer, distinct
shares and a single durable non-rollbackable ticket ledger. It is not a
reusable key guarantee; no retry after burn. See SHARE-AUTH.md.

## FORTRESS: isolate ideal terms

For q distinct classical AES input blocks, switching a uniform random
permutation to a uniform random function costs at most q(q-1)/2^129.
For a single maximum-size fresh object encryption, q<=2^36, term <2^-57.
This is a loss in a particular hybrid, NOT an attack cost or a statement
that AES or FORTRESS has 57 bits of security. AES PRP advantage and all
other real primitive/hybrid terms are separate and unquantified.

In an ideal independent-random-function tag game with v fresh candidate
transcripts, guessing a still-secret 512-bit tag has union term v/2^512;
if both 512-bit branches are ideal and independent the term is v/2^1024.
With a third independent ideal 128-bit tag the joint term is v/2^1152;
with only that tag secret use v/2^128. Clamp all terms to one. These are
tag-guessing terms ONLY, not complete INT-CTXT bounds. No application of
the joint term to public commitments (which leak key-dependent information),
no inference of additive security, no adaptive or quantum-superposition
oracle proof. Real PRF/CMAC/PRP advantages may dominate. Reused key/header
can repeat streams or allow valid record splicing, outside the fresh forgery
game.

For SIV, q distinct (D,M) inputs produce uniform independent 512-bit
synthetic values in the ideal-function model. A union bound q(q-1)/2^513
gives <2^-473 at q<=2^20. This is the inner encryption-only collision term,
not a complete misuse-resistant AEAD or CCA bound. Repeated inputs leak
equality; outer AES-GCM-SIV and inner forgery checks must not be added as
independent tag security bits. See FORTRESS-SIV.md and FORTRESS-C-SIV.md.

## Standard AEADs and post-quantum primitives

CORE-SIV and the outer SIV use AES-256-GCM-SIV (RFC 8452); CORE-STREAM uses
ChaCha20-Poly1305 (RFC 8439). Both use 96-bit nonces, 72-byte AAD and 128-bit
tags; unique record nonces under a fresh key. Maximum outer plaintext is
1 MiB + 64 bytes, and per-record ChaCha data uses <=16384 64-byte blocks.
RFC 8452 section 9 discusses security as a function of total messages,
message lengths and nonce repetitions; RFC 8439 sections 2.8 and 4 specify
the counter/nonce constraints and authentication considerations. These
counts do not instantiate full security bounds. Do not extrapolate an
ideal 128-bit tag guess formula into a real AEAD guarantee. ML-KEM-1024 and
ML-DSA-87 parameter categories are properties of the standard parameter
sets, not quantum-bit estimates for HYBRID-PQ or signed transfer. X25519 is
classical. No quantitative Q2 or end-to-end hybrid bound established.

For independent uniform random 256-bit object identifiers, m draws have
collision union term m(m-1)/2^257. This only bounds ID collisions, not
entropy reuse or key/nonce collisions across deliberately reused keys.
All displayed logarithms are approximate for readability; exact comparisons
use rational/integer arithmetic.

## Reproduce

```sh
python3 verification/test_security_bounds.py
python3 verification/security_bounds.py --block 1048576 --blocks 1048575 \
  --attempts 4294967296 --threshold 16 --objects 4294967296 --out bounds.json
```

All six SGG4 geometry extrema (three block sizes, minimum/maximum N) are
checked independently of the selected scenario. The JSON reports exact
numerators and denominators, plus display-only negative-log2 values.
No inference from passing arithmetic tests to production readiness.

References: RFC 8452 (https://www.rfc-editor.org/rfc/rfc8452.html),
RFC 8439 (https://www.rfc-editor.org/rfc/rfc8439.html), FORMAT.md,
SHARE-AUTH.md, FORTRESS-SIV.md, FORMAL-MODELS.md.
