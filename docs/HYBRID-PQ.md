# HYBRID-PQ v1 (experimental recipient key transport)

This is a separate key transport format, not a new SGG4 encryption suite. It wraps an existing freshly generated computational key envelope, retaining the original independent content keys. ABSOLUTE-255/521 are rejected. Transport necessarily introduces computational security assumptions, even when the underlying data encryption has a stronger ideal property.

## Algorithms and encoding

ML-KEM-1024 (FIPS 203, category 5) and ephemeral-static X25519 (RFC 7748) are independently generated. X25519 is not post-quantum. All byte counts are fixed; no negotiation or downgrade fallback. Public keys must be authenticated independently before use. Recipient secret files are unencrypted and private.

- Public file P: ASCII SGG4HPK1 || ML-KEM encapsulation key (1568 bytes) || X25519 public key (32 bytes). Total 1608 bytes.
- Secret file: ASCII SGG4HSK1 || 64-byte ML-KEM key-generation seed (d||z) || 32-byte X25519 secret. Total 104 bytes. The seed representation is local to this format.
- Packet prefix F: ASCII SGG4HPQ1 || original canonical 64-byte SGG4 header H || SHA-512(P) || ML-KEM ciphertext (1568 bytes) || ephemeral X25519 public key (32 bytes). Total 1736 bytes.
- Let Zm be the 32-byte ML-KEM shared secret, Zx the 32-byte X25519 shared secret. Reject all-zero X25519 results in both directions. ML-KEM public-key decoding validates the encoding; ML-KEM implicit rejection is preserved.
- T = ASCII SGG4/HYBRID-PQ/v1 followed by NUL || P || F.
- W = KMAC256(Zm,T,32 bytes, customization ASCII SGG4) XOR first32(HMAC-SHA-512(Zx,T)).
- Packet = F || AES-256-GCM-SIV.Encrypt(W, zero[12], original secret key body, AAD=T). The nonce is fixed because a new independently encapsulated pair of shared secrets is required for every wrap; the misuse-resistant primitive is a second safeguard. Exact packet length is 1736 + static_key_bytes + 16. The original 72-byte public envelope prefix is reconstructed only after authentication. No extra bytes accepted.

The complete public-key bytes and both encapsulations, suite and object header are bound into the derivation and AEAD AAD. The fingerprint is routing/context metadata, NOT independent proof of recipient identity. Anyone knowing the public key can create a valid packet; sender authentication is absent.

## Conditional combiner reasoning

In an ideal model with an independent uniform hidden branch secret, the keyed PRF for that branch can be replaced by an independent random function on the public transcript; XOR with an independently fixed other branch output preserves uniformity. This gives a restricted passive hybrid argument, subject to the KEM/shared-secret indistinguishability and PRF assumptions, transcript uniqueness and independence. For chosen-ciphertext, adaptive compromise, cross-transcript decapsulation and quantum adversaries, additional reduction work is necessary. A transcript-bound PRF combiner is not automatically IND-CCA secure for arbitrary malicious component algorithms. No end-to-end concrete or quantum proof is claimed. The 256-bit wrapping key and underlying components set limits; wrapping a 2304/2560-bit envelope does not create equivalent transport strength. A future quantum adversary can attack X25519; the PQ claim depends on ML-KEM and the symmetric mechanisms. No independent second PQ family yet. HQC requires a separately identified version and analysis.

## Threat boundaries

Recipient private key compromise allows decryption of archived packets: no forward secrecy. No sender identity, certificate management, replay protection, anti-rollback, malicious recipient protection, key confirmation to sender, or side-channel certification. The secret file and reconstructed content keys must be protected. Key generation publishes two separate files; failures may leave an orphan private key. No secure deletion claim. Only trusted local POSIX filesystem semantics are supported. This format is experimental and is not HPKE, TLS, a standardized hybrid KEM, or a FIPS-validated module.

## CLI

```sh
sgg4 pq-keygen --secret recipient.sk --public recipient.pk
# Verify recipient.pk through an independently authenticated channel.
sgg4 pq-wrap --key object.key --public recipient.pk --output object.pq --trusted-recipient
sgg4 pq-unwrap --packet object.pq --secret recipient.sk --key received.key
sgg4 open object.sgg restored.bin --key received.key
```

The --trusted-recipient flag acknowledges a prerequisite, not a verification operation. The original key is retained. Use fresh computational keys per object.

References: NIST FIPS 203; NIST SP 800-227 (2025), section 4.6; RFC 7748; RFC 8452. RustCrypto ml-kem 0.3.4 and curve25519-dalek 5.1.0 (RFC 7748 clamped Montgomery multiplication, all-zero rejection). Independent audit and standardized KAT validation of the dependency/backend remain required.
