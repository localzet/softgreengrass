# VERSION-GUARD v1 (experimental computational snapshots)

Detached ML-DSA-87 signed revision chain plus trusted local head. Only computational SGG4 objects (seven suites); ABSOLUTE and SGG3 MULTIVERSE intentionally excluded. No change to existing container or transport formats. Use fresh object keys and identifiers for EVERY revision. Adjacent repeated identifiers are rejected, but this is not a global key-reuse detector.

## Manifest
All integers big endian. 5003 bytes: 376-byte body followed by raw 4627-byte ML-DSA-87 signature. Body: ASCII SGG4VGM1 (8), independently provisioned series ID (32), revision u64 (8, starts at 1), predecessor (128, zero for genesis; otherwise SHA-512(previous complete manifest)||SHA3-512(previous complete manifest)), object length u64 (8), exact canonical SGG4 header (64), SHA-512(entire object)||SHA3-512(entire object) (128). Signature is pure ML-DSA on ASCII SGG4/VERSION-GUARD/v1 followed by NUL || complete 2600-byte SGG4SPK1 public key file || body. No alternate encodings.

A new successor must have the same trusted series and signer, strictly next revision and exact predecessor digest. Reject invalid signatures, changed object digests, malformed geometry, adjacent repeated object identifiers, forks and gaps. Authority can sign forks; the local guard accepts at most one successor for a given head. No distributed fork detection or globally synchronized state.

## Local trusted state and opening
Initialize a NEW mode-0700 directory only after independently authenticating the authority key and series ID. State head contains ASCII SGG4VGS1 || series ID || complete public key file (2640 bytes), followed by the last accepted manifest (absent only at initial genesis). Existing missing or malformed head fails closed; no automatic reset. A stable private lock file is never replaced. Exclusive advisory File::lock serializes cooperating accept/open operations on supported local POSIX filesystems (Rust >=1.89; no unsafe code). Trusted state directory and its parents must not be changed by hostile processes. Accept verifies signature and exact full ciphertext hash in one pass, then writes a private temporary head, syncs, atomically replaces head and syncs file and directory. Crash/failure after rename can leave the revision advanced even if the operation returned an error. Use vg-status to reinspect trusted state before recovery; do not reset. No guarantee on non-durable or rolled-back storage.

Guarded open reads the pinned current manifest under the same lock, decrypts all records into a private staged output, hashes exactly the bytes read by the record engine in the same pass, compares the full signed digest and canonical header, and publishes only after all checks succeed. No second open of untrusted ciphertext between hashing and decrypting. Previously accepted version files are rejected once head advances. Accept does not prove availability of the matching key or valid AEAD; guarded open still requires the correct key and all record checks. Plain open/verify are unchanged and bypass the guard by design: applications requiring freshness MUST use vg-open. Previously released plaintext is not revoked. Private temp files can survive crashes; no secure erasure.

## Conditional security and limits
For a fixed trusted authority and non-rollbackable serialized head, accepting an unsigned revision requires a signature forgery or collision of the complete manifest binding. Substituting different object bytes under a signed manifest with the same length and header requires collisions of both object hashes. Alternate manifests with the same predecessor link require collisions of both predecessor hashes. Neither requires assuming independent hash algorithms for the implication. Under these computational assumptions and faithful state transitions, a replay with revision <= current is rejected, a gap is rejected, and an alternative signed fork cannot replace an accepted head. This does not detect withholding of newer revisions, intentional signing of old data as a new revision, compromise of authority, resetting/cloning/rolling back trusted state, or globally inconsistent replicas. Without externally trusted persistent state no standalone ciphertext or signature can establish freshness. No TPM, remote witness, hardware monotonic counter, or crash-injection validation yet. No perfect-secrecy or deniability claim for this extension.

## CLI
Provision a fresh public 32-byte series identifier (64 hex digits), independently authenticate it and signer public key. Use sig-keygen to generate the authority key. Example, with SERIES already provisioned:
```sh
sgg4 vg-init --state guard --public authority.pk --series "$SERIES" --trusted-anchor
sgg4 vg-sign first.sgg --secret authority.sk --series "$SERIES" --manifest first.vg
sgg4 vg-accept first.sgg --state guard --manifest first.vg
sgg4 vg-status --state guard
sgg4 vg-open first.sgg restored.bin --state guard --key first.key
sgg4 vg-sign second.sgg --secret authority.sk --series "$SERIES" --previous first.vg --manifest second.vg
sgg4 vg-accept second.sgg --state guard --manifest second.vg
```
Never restore a stale guard directory from backup. Advance only after trusted authorization; separate secure backups/recovery policy is required. No interaction with the OTP consumption ledger or signed key transport is added by this version.
