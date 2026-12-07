# FORTRESS-C: complete-key record commitment (experimental)

## Motivation
In FORTRESS-3 the independently keyed MACs authenticate the ciphertext, not the encryption keys. A maliciously altered stream key with unchanged MAC keys can pass record authentication and produce a different plaintext. The test full_key_binding_and_legacy_counterexample exhibits this for each of the three stream components. File-level padding checks may independently reject such a record; this is a record-level counterexample, not a claim that arbitrary file substitutions succeed.

## Exact construction
Suite identifier 7; H is the existing 64-byte header including suite 7. Let D_j = H || u64(j), K the complete 320-byte FORTRESS-3 key encoding, C the B-byte ciphertext obtained by the existing three-stream algorithm, and T the existing 144-byte MAC concatenation. Define the fixed 26-byte domain string as ASCII SGG4/FORTRESS-C/commit/v1 followed by one NUL byte (the literal bytes in the implementation are normative). Let X = domain || K || D_j.

U = SHA-512(X) || SHA3-512(X).
Record = C || T || U. Tag length = 144+128 = 272 bytes. The header and key envelope retain the base format. All comparisons of expected tag bytes use constant-time equality before release of plaintext. Fresh key per object remains mandatory; no nonce-misuse guarantee.

## Conditional commitment reduction
Consider an adversary returning a single record R and two accepted openings under tuples (K,H,j) and (K',H',j'). All fields have fixed lengths and the domain is fixed, so the encoding X is injective. If the tuples differ, both checks imply SHA-512(X)=SHA-512(X') and SHA3-512(X)=SHA3-512(X') with X != X'. This produces a collision in each hash. The reduction can output either pair directly; for either hash h, Adv_bind(A) <= Adv_CR_h(B_h), with comparable running time. No independence assumption between the two hash algorithms is required for this implication. If the tuples are equal, the ciphertext and deterministic decryption fix the plaintext. Thus the same record cannot efficiently open to distinct complete tuples assuming collision resistance of at least one hash. This is a restricted record-level, full-input binding statement, not an unrestricted AEAD certification. The same implication applies to two valid openings of an entire object, by considering record zero. In the ideal 512-bit hash model, generic birthday collision search is order 2^256 classical or 2^(512/3) quantum queries for one hash; these are not proven concrete bounds for the combined scheme.

## Privacy and authenticity boundaries
The commitments are public key verifiers. They depend on all stream and MAC keys; therefore the previous partial-compromise privacy proof cannot simply be reused. Collision resistance alone does not imply hiding or pseudorandomness. A separate proof must address hidden-input hashing and correlated primitive instantiations (SHA-512/HMAC, SHA3/KMAC), adaptive verification and quantum queries. Do not model these concrete related algorithms as independent ideal oracles without stating the assumption. Independent original MAC tags remain, and known plaintext may enable independent or meet-in-the-middle attacks; this extension does not prove a joint exhaustive-search cost or add key lengths into a security claim. The old MACs remain mandatory; the new commitment is not a substitute for integrity and does not by itself prove preservation of the old integrity bound under auxiliary leakage. No password-only use.

## References
RFC 9771, Properties of Authenticated Encryption with Associated Data (AEAD) Algorithms, https://www.rfc-editor.org/rfc/rfc9771.html.
Bellare and Hoang, Efficient Schemes for Committing Authenticated Encryption, EUROCRYPT 2022.
On Committing Authenticated-Encryption, https://eprint.iacr.org/2022/1260.
These works motivate distinguishing commitment from conventional integrity; suite 7 is a research extension, not a standardized transform or a claim that their theorems apply automatically.
