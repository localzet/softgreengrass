# HYBRID-PQ HQC laboratory — no stable wire format

Status: 2026-12-08. NIST selected HQC in March 2025, but its final standard is not yet published. HQC 5.1 (2026-11-09) is described by the December 2026 IETF security considerations draft; this lab deliberately pins hqc-kem 0.1.0-rc.0, whose upstream documentation identifies a February 2026 revision based on HQC 5.0. Do not equate this implementation with HQC 5.1 or final FIPS 207. The dependency is a release candidate.

This separate Rust crate is excluded from the main CLI, production dependency graph, current key formats, and signing protocol. No serialized transport is assigned a stable identifier. The goal is to exercise actual ML-KEM-1024 plus HQC-256 encapsulation, rejection behavior, transcript binding, and bounded AEAD wrapping on synthetic secret material. No X25519 in this lab; the existing HYBRID-PQ v1 is unchanged. No FFI in the lab's own code.

Both secret seeds and encapsulation randomness originate independently from OS CSPRNG. Let T be domain || fixed 64-byte context || ML-KEM public key || HQC public key || ML-KEM ciphertext || HQC ciphertext. Fixed component lengths make this encoding unambiguous. W = KMAC256(Zm,T,32 bytes, customization SGG/HQC-LAB/ML-KEM) XOR first32(HMAC-SHA-512(Zh,ASCII SGG/HQC-LAB/HQC || NUL || T)). Wrap 32..320 bytes using AES-256-GCM-SIV with W, zero nonce, and AAD T. Each wrap must use fresh encapsulation randomness. No serialization or stable file format is defined.

The XOR of an independent hidden uniform PRF output and a fixed independent branch output remains uniform in a restricted ideal model. A full multi-KEM CCA reduction, malicious public key and correlated-input analysis, quantum bounds, failure-rate analysis and backend audit are NOT established. Round-trip and corruption tests do not establish IND-CCA or constant-time behavior. No sender authentication, forward secrecy, replay protection, ABSOLUTE wrapping, or production recommendation. HQC shared-secret zeroization and all backend internals require review.

Before a stable profile: adopt and pin the final standard version; compare official KATs and independent implementations; verify canonical decoding and implicit rejection; review timing leakage and dependencies; analyze the full hybrid security game; specify a new versioned wire format and signed transport integration. No silent fallback.

References:
- https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption
- https://datatracker.ietf.org/doc/draft-na-cfrg-hqc-pqc/
- https://docs.rs/crate/hqc-kem/0.1.0-rc.0
