# SOFTGREENGRASS — SGG4 Rust
Experimental implementation of six published SGG4 profiles and the FORTRESS-C, FORTRESS-SIV and FORTRESS-C-SIV extensions. Not independently audited. Do not rely on this as the sole protection for sensitive data.

## License

Proposed **SOFTGREENGRASS Research License 1.0** (SGG-RL 1.0): source-available
research use, education, independent audit and redistribution under its terms.
Operational deployment or commercial exploitation outside permitted research
requires separate written authorization. Not OSI open source. See [LICENSE](LICENSE)
and [licensing notes](docs/LICENSING.md); adoption by the rightsholders and
third-party notice review remain release gates.

## Build and verification
```sh
cargo test --locked --all-targets
cargo build --locked --release
```
The integration test reconstructs all six published Python fixtures and compares whole-container SHA-512 digests. File tests cover roundtrips, corruption, no-clobber publication and OTP ledger races.

## CLI (trusted local POSIX only)
```sh
cargo run -- seal input.bin output.sgg --suite fortress-3 --key output.key
cargo run -- verify output.sgg --key output.key
cargo run -- open output.sgg restored.bin --key output.key
mkdir -m 700 ledger
cargo run -- prepare-absolute --suite absolute-521 --key once.key --block 65536 --blocks 100 --entropy-file fresh-random.bin
cargo run -- seal-prepared input.bin once.sgg --key once.key --registry ledger
```
External entropy must be independent uniform secret bytes, never reused. OS random demo is computational only. Keep keys private and independent of objects. A failed operation may leave an orphan key or consumed OTP; never retry a consumed key. The ledger protects only a single trusted, durable, non-rollbackable registry; copying keys or using another registry defeats it. See SECURITY.md.

## Format

See [the normative byte-layout description](docs/FORMAT.md). CI verifies all six published container digests and 27 bidirectional Python/Rust file cases (nine suites at all three block sizes). Rustfmt and Clippy are enforced.

## FORTRESS-C (experimental)

Use `--suite fortress-c` for the new, separately identified committing-record profile. See [the construction and limitations](docs/FORTRESS-C.md). It is not a claim of more bits of privacy or audited security.

## FORTRESS-SIV (experimental)

Use `--suite fortress-siv` for the deterministic inner SIV plus outer AES-256-GCM-SIV profile. See [the precise construction and misuse model](docs/FORTRESS-SIV.md). Do not intentionally reuse object keys or identifiers; deterministic equality leakage and primitive usage limits remain.

## FORTRESS-C-SIV (experimental)

Use `--suite fortress-c-siv` for the separately identified SIV plus complete-key and outer-record commitment profile. See [the security model](docs/FORTRESS-C-SIV.md). This is not a production recommendation; fresh object keys and identifiers remain required.

## ABSOLUTE-THRESHOLD (experimental key storage)

Split an ABSOLUTE key envelope using `split-absolute`, then recover from exactly t trusted shares with `recover-absolute --trusted-shares`. See [the format and proof](docs/ABSOLUTE-THRESHOLD.md). Separate fresh uniform coefficient entropy is required for information-theoretic sharing; no authentication or distributed ledger is provided. Original and recovered keys must remain secret.

## HYBRID-PQ (experimental)

ML-KEM-1024 plus X25519 recipient key transport for computational SGG4 envelopes only. Use `pq-keygen`, `pq-wrap --trusted-recipient`, and `pq-unwrap`. See [format and threat model](docs/HYBRID-PQ.md). Authenticate recipient public keys independently; no sender authentication or forward secrecy. ABSOLUTE is deliberately excluded.

## MULTIVERSE / SGG3-PQ-1 (experimental)

Static multiple-interpretation containers in the separate SGG3 format from the original article. Use `mv-seal`, `mv-open`, `mv-verify` and `mv-inspect`. See [the format and scope](docs/MULTIVERSE.md). Only selected-slot integrity, conditional static occupancy hiding, and trusted local file operations; no coercion or multi-snapshot guarantee.

## PQ-SIGNATURES v1 (experimental)

Detached ML-DSA-87 sender authentication for a computational SGG4 object and its HYBRID-PQ v1 packet. Use `sig-keygen`, `sig-sign`, `sig-verify`, and preferably `pq-open-signed`. See [format and threat model](docs/PQ-SIGNATURES.md). Independently authenticate the sender public key. If using the legacy split `pq-unwrap-signed` and `open` workflow, keep the object immutable through subsequent decryption. No replay or certificate infrastructure.

## Authenticated threshold recovery (experimental)

Use `auth-shares` with trusted original shares, then `recover-authenticated` with a private one-attempt verifier bundle, public masked tags and a durable registry. See [the format and conditional proof](docs/SHARE-AUTH.md). No change to legacy sharing; no fallback to unauthenticated recovery.

## VERSION-GUARD v1 (experimental)

Signed computational snapshot chains with a pinned authority and trusted durable local head. Use `vg-init`, `vg-sign`, `vg-accept`, `vg-open`. See [format and freshness assumptions](docs/VERSION-GUARD.md). No absolute freshness against state rollback, no distributed consensus, and no integration with ABSOLUTE or MULTIVERSE.

## OBLIVIOUS / Path ORAM laboratory

Independent bounded volatile Rust API (`oram::Oram`, `BucketStore`, `MemoryStore`). Fixed-path encrypted read/write traffic and trusted client freshness counters. See [protocol and threat model](docs/PATH-ORAM.md). No persistent storage or CLI integration, no local side-channel guarantee.

## Fixed-width ABSOLUTE fields

Both prime-field tag engines and share authentication now use fixed-width arithmetic; BigUint is a development-only reference. See [derivation and validation](docs/FIXED-FIELD.md). Machine-level constant-time certification remains pending.

## Security testing

Deterministic mutation regressions plus isolated coverage-guided fuzz targets for headers, records, HYBRID-PQ, ORAM and authenticated file operations. See [fuzzing instructions](docs/FUZZING.md). No production security certification.

## Formal model checks

Separate SMT and exhaustive finite-field verification in `verification/`; see [scope and correspondence](docs/FORMAL-MODELS.md). Not full Rust refinement, cryptographic proof or audit.

Use `pq-open-signed` for authenticated direct decryption without exporting a content key. It checks sender before decapsulation and rechecks the signed digest of the bytes actually decrypted.

## Release readiness

See [profile guarantees and release gates](docs/RELEASE-GATES.md) and [internal security review](docs/INTERNAL-REVIEW.md). No production 1.0 or audit claim.

[Research release evidence](docs/RELEASE-EVIDENCE.md): same-environment clean build comparison, end-to-end benchmarks, preliminary timing experiment and extended ASan fuzzing. No production release claim.

## Research candidate preparation

The candidate version is `1.0.0-rc.1` (not a published tag). `sgg4 --version` reports the crate version. See [native builds, large-file stress and packaging](docs/RESEARCH-CANDIDATE.md). CI artifacts only; no stable release. License adoption and third-party notice review remain required.

[Artifact verification and optional build provenance](docs/ARTIFACT-PROVENANCE.md): validate archive structure, expected commit/target and checksums, then require GitHub signed provenance before executing a distributed candidate. No automatic public release.

[Security Assurance Dossier](docs/ASSURANCE-DOSSIER.md): exact-source claim and risk index, CI evidence and reviewer checklist; internal evidence only, not an independent audit.

[Quantitative security accounting](docs/SECURITY-BOUNDS.md): exact rational ideal terms and per-key encryption counts; no concrete security level or production usage claim.
