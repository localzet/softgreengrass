# Release readiness and profile guarantees

Status: research implementation, not independently audited. This document is a release gate definition, not an assertion that the gates have passed. Do not tag 1.0 stable or publish a production assurance claim on the basis of the current test suite.

## Profile matrix

| Profile | Key material | Per-record expansion | Confidentiality model | Special properties / limitations |
|---|---:|---:|---|---|
| CORE-SIV (1) | 32 B/object | 16 B | AES-256-GCM-SIV | nonce misuse resistance within primitive bounds, no commitment or freshness |
| FORTRESS-2 (2) | 256 B/object | 128 B | two independent keyed streams and tags | conditional single-branch privacy/integrity; no full composition proof |
| ABSOLUTE-521 (3) | B+132 B/record | 66 B | OTP with independently uniform pads | ideal perfect secrecy, masked polynomial one-time authentication; no commitment |
| FORTRESS-3 (4) | 320 B/object | 144 B | three independent keyed streams and tags | conditional hedge, no full composition proof |
| CORE-STREAM (5) | 32 B/object | 16 B | ChaCha20-Poly1305 | unique nonce per key required |
| ABSOLUTE-255 (6) | B+64 B/record | 32 B | OTP with independently uniform pads | same ideal model, different field |
| FORTRESS-C (7) | 320 B/object | 272 B | FORTRESS-3 plus commitments | restricted record binding, public commitment leakage; no full privacy reduction |
| FORTRESS-SIV (8) | 288 B/object | 80 B | inner SIV and outer AES-GCM-SIV | deterministic repeat equality; no complete misuse-resistance reduction |
| FORTRESS-C-SIV (9) | 288 B/object | 208 B | FORTRESS-SIV plus commitments | restricted record binding; no full combined leakage/misuse proof |
| MULTIVERSE (SGG3) | 128 B/interpretation | 128 B + slot overhead | static two-branch PRF model | conditional occupancy hiding, selected slot only, no coercion or multi-snapshot protection |

Key sizes are not security bits. Every computational object requires fresh independent key material and object ID. B is the public block size. For ABSOLUTE the ideal claims require independent uniform entropy (not OS CSPRNG demo), secret storage and one-time consumption. See FORMAT.md and individual construction documents for exact encodings and assumptions.

## Extensions

- HYBRID-PQ: computational ML-KEM-1024 + classical X25519 only; no forward secrecy or full adaptive composition proof.
- PQ-SIGNATURES: ML-DSA-87 with independently trusted sender key; prefer direct signed open; no replay prevention.
- VERSION-GUARD: computational snapshots only, pinned signer, trusted non-rollbackable serialized local state.
- ABSOLUTE-THRESHOLD and SHARE-AUTH: trusted dealer, independent entropy, separate trusted verifier and registries; no VSS, MPC or distributed freshness.
- HQC: separate pre-standard research crate, not a supported transport.
- Path ORAM: volatile bounded prototype, not persistent or active-adversary-private storage.

## Research prerelease gates (all mandatory before a tagged research candidate)

1. Exact-head Rust debug/release, rustfmt, Clippy, cross-library interoperability, formal model checks and sanitizer smoke CI green.
2. All tracked Cargo.lock graphs pass current RustSec advisory scan without unreviewed exclusions; actual dependency graph matches committed lockfiles.
3. Public format and CLI compatibility documented, old published vectors unchanged, migration notes and explicit experimental warning.
4. Supported compiler, target, OS and dependency versions captured; clean builds from exact commits with locked dependencies. Compare binaries from two clean identical build environments before claiming bit reproducibility.
5. Record benchmark environment, input geometry, elapsed time and correctness checks. Report observations, not timing leakage proofs.
6. Maintain a list of unresolved issues and research-only modules. No production guarantee on a prerelease.

## Additional stable 1.0 production blockers

- Independent expert cryptographic and implementation review, with findings resolved or transparently scoped out.
- Complete security reductions or explicit removal of unsupported security claims for experimental suites; quantitative usage limits.
- Architecture-specific assembly and leakage analysis, memory lifecycle and crash/rollback validation.
- Broader and longer fuzz campaigns, independent transport/KAT coverage, large-file stress and supported-platform validation.
- Final HQC standard and independent validation before any supported HQC transport.
- Explicit hardware/external state model for rollback and OTP consumption; no absolute claim from a local directory alone.
- Release artifact provenance, verified reproducibility if claimed, and supported maintenance/security disclosure policy.

The internal audit, differential tests, and SMT models cannot replace these gates. A research prerelease must be labeled as such. A version number is not a security certification.

Before public distribution, the relevant rightsholders must adopt the proposed SGG-RL 1.0 (LICENSE), confirm rights to redistribute dependencies and documentation, complete a third-party license/notice review and obtain legal review; CI artifacts are research evaluation only. Candidate version numbering does not waive any gate. See RESEARCH-CANDIDATE.md.

The [assurance dossier](ASSURANCE-DOSSIER.md) records evidence and open review criteria. Its successful generation is not independent audit, legal clearance, provenance issuance or release authorization.

[Quantitative security accounting](SECURITY-BOUNDS.md) separates exact geometry and restricted ideal probability terms from still-unestablished concrete usage limits. Passing its arithmetic checks does not close the quantitative-security blocker.
