# SOFTGREENGRASS — SGG4 Rust
Research implementation of the six published SGG4 profiles. Not audited. Do not rely on this as the sole protection for sensitive data.

This first milestone ports the record engine and header/key-envelope validation. It deliberately does not expose a file encryption CLI until fresh-key generation, atomic publication and OTP consumption are implemented. The low-level record API requires caller-enforced uniqueness of (key, header, index); FORTRESS-3 AES-CTR additionally requires a fresh AES key per object. ABSOLUTE requires fresh independent uniform pad and field elements per record; CSPRNG output is not perfect secrecy.

Run cargo test --all-targets. The integration test reconstructs all six published Python fixtures and compares whole-container SHA-512 digests. BigUint arithmetic in ABSOLUTE is variable time; this is a reference implementation, not a hardened backend.
