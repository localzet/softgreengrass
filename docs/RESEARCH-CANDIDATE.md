# SOFTGREENGRASS 1.0.0-rc.1 — research candidate preparation

This is a candidate version identifier, not a released tag or stable production version. Not independently audited. Cargo publish remains disabled. SGG-RL 1.0 is the proposed research license (LICENSE). The relevant rightsholders must adopt it and complete third-party redistribution review before public release. The workflow produces CI artifacts for evaluation only and never creates a GitHub Release, tag or publishes to a registry.

## Native validation and archives

Pinned Rust 1.100.1; native Linux x86-64 (Ubuntu 24.04), Linux AArch64 (Ubuntu 24.04 ARM), macOS AArch64 (macOS 15). Each runs the full Rust release test suite and builds the binary from the exact event commit and committed Cargo.lock. Windows CLI intentionally unsupported (POSIX filesystem semantics required). Other targets remain unvalidated. Host images and toolchains can vary; this is not cross-platform bit reproducibility or platform certification.

Archives include the native executable, BUILD.json (commit, target, compiler, version, epoch, lockfile and binary digests), README, SECURITY, LICENSE, format/research documentation and Cargo.lock. BUILD.json records the license identifier and exact license SHA-256. Names bind the target and short commit; the manifest records the full commit. Sorted tar entries with normalized uid/gid, modes, mtime and gzip timestamp. SHA-256 and SHA-512 sidecars cover the compressed archive; verify exact contents and run a smoke roundtrip with the extracted executable before upload. Hashes detect corruption given independently authenticated expected values, not origin by themselves. Optional opt-in build provenance is described below; no automatic installer or package-manager publication. No secret material in artifacts.

## Large files

Linux x86-64 stress: 64 MiB + 17 bytes (non-aligned), B=1 MiB and N=65 for all nine SGG4 profiles. A fresh fixture and disposable key per suite. Validate exact container and key lengths, full verify and SHA-256 recovered plaintext; corrupt the final tag, truncate and append and assert no output; verify existing output is not overwritten. CORE-SIV additionally exercises direct signed transfer and guarded opening at the same size, including late corruption. SGG3 uses two occupied slots, one large and one short interpretation, both recovered and both rejected after final-tag damage. The stress harness streams the fixture and SHA-256; it does not measure peak RSS or test the maximum geometry. ABSOLUTE uses OS-random demo mode only. No claim of unconditional entropy from these tests.

## Release blockers

See RELEASE-GATES.md for the required independent audit, leakage/crash validation, production security proofs and support policy. Resolve licensing and verify artifact provenance before distributing. Record actual CI results before claiming any target support. No stable 1.0 publication by this change.

Release-evidence CI runs on source or root manifest/lock changes; extended fuzzing runs on root manifest/lock and fuzz changes (as well as manual dispatch). Require results from the candidate commit, not only from a prior version. Any subsequent release tag must identify a reviewed exact commit; packaging archives from another commit are not interchangeable.

All verification workflows fetch the exact event commit by SHA rather than a moving branch ref, then retain the detached HEAD and object-format assertions. The first candidate workflow passed both Linux platforms and large-file stress; a delayed macOS runner correctly refused a newer branch HEAD. This checkout fix is not a relaxation of the commit verification gate.

See [artifact provenance](ARTIFACT-PROVENANCE.md) for read-only inspection and opt-in main-only attestations. No automatic release or tag is created.

Native archives include machine-readable and human-readable THIRD-PARTY-NOTICES from the actual core dependency graph, with exact lockfile coverage, target metadata and pending-review status. See LICENSING.md. These do not constitute legal clearance.

Each candidate archive includes CycloneDX 1.6 SBOM.cdx.json with conservative locked graph, binary hashes and exact source identity. See [SBOM](SBOM.md).

[CBOM](CBOM.md) and CRYPTO-CATALOG.json provide source-derived cryptographic asset descriptions and exact source hashes alongside the software inventory. Neither is an audit or proof of coverage.
