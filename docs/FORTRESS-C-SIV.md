# FORTRESS-C-SIV (suite 9): experimental committing SIV

## Goal and scope

Combine the inner synthetic-IV and outer AES-GCM-SIV construction of suite 8 with an explicit collision-based binding to all key components and the complete outer record. This is a new suite, not a change to the original eight formats. The binding theorem below is separate from the open privacy and misuse-resistance questions under additional commitment leakage. No production security certification.

## Exact encoding

H is the existing 64-byte header including suite identifier 9. D = H || u64(j), n = zero[4] || u64(j). The key K consists of the same five independently generated components as in suite 8, totaling 288 bytes. Use the complete suite 8 algorithm with D and n from the suite 9 header to obtain E, the B+80-byte outer AEAD record (including the outer AEAD tag). Let L be the ASCII bytes of SGG4/FORTRESS-C-SIV/commit/v1 followed by one NUL byte.

X = L || D || E || K

U = SHA-512(X) || SHA3-512(X)

R = E || U.

Lengths are fixed or determined by the header: D=72 bytes, K=288 bytes, E=B+80 bytes, U=128 bytes, R=B+208 bytes. The encoding of X is injective over accepted tuples because D contains the canonical header/geometry, j is fixed-width, and K has fixed length. The existing key envelope SGG4KEY1 || H || K has length 360 bytes. The object layout, encrypted metadata, zero padding and file publication rules follow FORMAT.md.

Open: parse canonical header and record length; verify U with constant-time equality before attempting outer AEAD; authenticate the outer AES-GCM-SIV record; decrypt inner stream and recompute the 64-byte synthetic IV; compare it in constant time; release plaintext only after all checks pass. The whole-file API additionally validates all records and canonical padding before publication.

## Conditional binding theorem

Game: an adversary outputs a single record R and two distinct accepted tuples (K,H,j) and (K',H',j'). Because accepted record lengths determine B and hence the boundary of E and U, both openings parse the same E and U. By injectivity, the distinct tuples yield X != X'. Acceptance implies that each 64-byte commitment component agrees for the two inputs. The adversary therefore produces a collision for both SHA-512 and SHA3-512.

For either hash h, a reduction outputs (X,X') and achieves at least the adversary's binding-game success probability at comparable cost. No independence assumption on the hash functions is required for this implication; collision resistance of either suffices for this restricted binding property. The same tuple fixes the plaintext through deterministic decryption. For whole objects, two distinct valid opening tuples imply a binding violation for record zero, provided canonical parsing and all checks hold. The result is not a proof of all AEAD commitment notions or a numerical concrete security level.

## Misuse and privacy: what remains open

For the unwrapped E the assumptions and limited ideal-function analysis of FORTRESS-SIV.md apply to the suite 9 domains. The published record R also reveals U, a deterministic function of the full secret K and E. Collision resistance alone does not imply hiding, pseudorandomness, or preservation of privacy or integrity of the composition. Public U enables offline testing of candidate keys and introduces correlated use of SHA-512/HMAC and SHA3/KMAC. In a separate independent-random-oracle model, commitments to distinct unqueried secret-bearing X inputs can be simulated as fresh values, with repeated-input consistency; bounding the event that the adversary queries the actual X, particularly with correlated side information or quantum queries, is an additional obligation. No such concrete bound or full security reduction is claimed here.

The inner SIV design avoids the fixed-stream XOR mechanism for distinct plaintexts under the ideal assumptions; tests demonstrate this regression, not a proof of complete misuse resistance with the public commitments. Exact repeats leak equality. The outer primitive's usage limits still apply. The 128-byte commitment is not a MAC, and the 208-byte total overhead is not a 1664-bit strength claim.

## Snapshot and lifecycle limitation

An old independently valid record at the same index, with the same header and key, passes all three checks. An adversary can splice records from different revisions if the caller deliberately reuses both key and header. Tests preserve a concrete mixed-snapshot counterexample rather than claiming this has been fixed. Even whole-object authenticated revisions cannot prevent rollback without an external trusted freshness anchor. Always use fresh object keys and identifiers; no replay, rollback, unlimited nonce-reuse, side-channel, or full post-quantum security claim.

## Verification

Rust tests isolate all three checks, exercise substitutions in all five key components, reject cross-suite/context reuse, and demonstrate equality leakage and the absence of the legacy fixed-stream XOR relation in a public fixture. Python/OpenSSL cross-checks both directions and full bytes for all three record sizes; tests include a valid outer AEAD plus valid commitment but invalid inner SIV, as well as a valid commitment with invalid outer AEAD. Test keys are public and disposable. See RFC 8452 and RFC 9771 for terminology and the standardized primitive; the composite scheme is experimental.
