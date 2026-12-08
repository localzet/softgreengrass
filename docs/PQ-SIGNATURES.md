# PQ-SIGNATURES v1: authenticated computational key transfer

Separate detached signature format for a computational SGG4 object and a HYBRID-PQ v1 packet. Existing unsigned transport remains available, and no existing format is changed. The application must explicitly require signed transport when authenticity is necessary; no automatic fallback in signed verification. Not for secret shares, ABSOLUTE or MULTIVERSE: public identity linkage and computational assumptions are separate from their security models.

## Encoding

ML-DSA-87, FIPS 204, category 5. RustCrypto ml-dsa 0.1.2. Pure ML-DSA on the application manifest, empty ML-DSA context; this is NOT the standardized HashML-DSA interface. Domain separation is in the manifest itself.

Public key file P = ASCII SGG4SPK1 || 2592-byte verification key (2600 bytes).
Private key file = ASCII SGG4SSK1 || 32-byte seed (40 bytes; not an expanded secret key).
Signature file = ASCII SGG4SIG1 || 4627-byte signature (4635 bytes).

Let O be the exact SGG4 object bytes, Q the exact HYBRID-PQ v1 packet bytes. Require canonical computational header H, exact object/packet lengths and identical H in O and Q. Q is bounded to 2072 bytes. All lengths are u64 big endian. Sign this manifest using the signing key corresponding to P:

ASCII SGG4/SIGNED-TRANSFER/v1 followed by NUL || P || u64(len(O)) || SHA-512(O) || SHA3-512(O) || u64(len(Q)) || Q.

The signature binds the whole container (including padding and all ciphertext records), recipient routing/encapsulation and encrypted key body, sender public key and domain. Object hashes are computed in one streaming pass; Q is read once into a bounded buffer. Signature verification precedes decapsulation in unwrap_signed, which uses the exact verified Q bytes. Key publication is no-clobber and occurs only after both checks succeed. For the legacy unwrap_signed followed by ordinary open, the caller must ensure the object remains immutable through subsequent open. Prefer the separate direct open_signed operation described below, which verifies the actual decrypted snapshot before publication.

## Conditional security

If a verifier accepts a new manifest not previously signed under a trusted verification key, this is a signature forgery in the usual unforgeability game (subject to concrete ML-DSA assumptions). If the manifest was signed previously but O differs, equal lengths and both equal object digests imply collisions in both SHA-512 and SHA3-512. Different Q bytes or P cannot encode the same manifest because of fixed fields and explicit lengths. The reduction concerns byte-level authenticity under trusted key selection, not the truth of any message or identity assertion. The two hash outputs are not an additive security-strength claim.

Public-key authenticity must be established out of band. The CLI --trusted-sender is an explicit acknowledgment, not a certificate check. A signature does not establish that the signer knows the content keys or that Q really decrypts O; the recipient must still successfully unwrap and authenticate all records. A valid signature can be replayed; no timestamp authority, freshness anchor, revocation, key rotation, forward secrecy or anti-rollback. Signing may expose sender linkage and is intentionally not imposed on MULTIVERSE. No proof of quantum composition, independent audit, or FIPS module validation. The RustCrypto dependency documentation explicitly states it has not been independently audited. Private seed storage and buffer erasure have the same trusted-POSIX limitations as other modules.

## Workflow

Generate an independent signing key with sig-keygen. Wrap a computational content key using pq-wrap and an authenticated recipient public key. Then:

```sh
sgg4 sig-keygen --secret sender.sk --public sender.pk
sgg4 sig-sign object.sgg --packet object.pq --secret sender.sk --signature object.sig
sgg4 pq-unwrap-signed object.sgg --packet object.pq --signature object.sig \
  --sender-public sender.pk --trusted-sender --secret recipient.sk --key received.key
sgg4 open object.sgg restored.bin --key received.key
```

Alternatively use sig-verify with the same object, packet, signature and independently trusted sender public key to verify without recipient secret. Preserve immutable object bytes until decryption. Never expose the sender private seed or recovered content key.

References: NIST FIPS 204, https://csrc.nist.gov/pubs/fips/204/final; RustCrypto ml-dsa 0.1.2 documentation, https://docs.rs/ml-dsa/0.1.2/ml_dsa/.

## Direct authenticated open (preferred)

```sh
sgg4 pq-open-signed object.sgg restored.bin --packet object.pq --signature object.sig \
  --sender-public sender.pk --trusted-sender --secret recipient.sk
```

First pass verifies the sender signature over exact packet bytes and the dual object digest, before decapsulation. The recovered envelope remains in zeroizing memory. A second pass feeds the same stream into the record engine and both hash functions; the authenticated digest and header must match before publishing plaintext. Even a replacement with valid AEAD records cannot be published unless it matches the signed snapshot digest (subject to collision resistance). The path may change between passes; no claim that untrusted bytes are never decrypted in the second pass, only that no output is published without all checks. No extra key file; private staged plaintext can remain after a crash. Legacy split workflow still requires immutable input. No replay protection.
