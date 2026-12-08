# Internal security review — 2026-12-08

Scope: targeted review of the merged source and locked dependency graphs, with corrective changes in this branch. This is a maintainer-side review, not independent cryptographic audit, certification or a release authorization.

| Finding | Disposition |
|---|---|
| A-01: split signed unwrap and ordinary open may consume a different valid snapshot if the ciphertext changes and record authentication still succeeds | Add direct signed open; verify signature before decapsulation, recheck exact decrypted byte stream against authenticated digest, no exported content key. Keep legacy API documented. |
| A-02: FORTRESS stream creates an ordinary owned plaintext copy before processing | Wrap owned stream buffer in Zeroizing from allocation; return protected plaintext on open. Does not erase dependency internals or compiler copies. |
| A-03: locked versions alone do not check known vulnerabilities | Add pinned cargo-audit CI against live RustSec for core, fuzz and isolated HQC graphs, retain JSON outputs; no advisory ignores. Advisory coverage is not code audit. |
| A-04: one-time pads and authentication tickets require a single trusted non-rollbackable ledger; identical external entropy or edited key headers can evade the object-ID registry | Existing trust boundary; not solved. Never reuse entropy or edit/reissue key identifiers. Do not publish a public unmasked secret fingerprint to detect reuse. Need a protected entropy allocation protocol and external monotonic state. |
| A-05: FORTRESS commitments and HYBRID-PQ combiner do not have complete adaptive/quantum security reductions | Existing research limitation, not resolved. No additive strength claims. |
| A-06: ORAM state is volatile and client-side traces/timing leak | Experimental only. Not resolved. |
| A-07: fixed-width arithmetic and zeroization not machine-level certified | Not resolved; inspect generated assembly, test timing and audit dependencies on supported platforms. |
| A-08: HQC backend is a pre-standard research release candidate | Keep isolated. No stable format/production integration. |
| A-09: signed or guarded data may have valid signatures but no available correct decryption key; withholding/forks across replicas remain possible | Documented model limitation. Not resolved. |

## Direct signed-open regression

The unit test emulates replacement after a successful authenticated first-pass digest: deliberately reuse a laboratory key and header to construct an alternative valid record. Ordinary record verification accepts the altered object; direct authenticated opening rejects it and does not publish output. Integration and independent Python/OpenSSL tests also cover the public direct CLI path, all seven computational suites, wrong trust acknowledgement and corrupted signatures. No wire-format changes.

## Release gate

Before a production 1.0 claim: resolve advisory findings, complete actual external expert review of the novel constructions and implementation, perform architecture-specific leakage and crash/rollback validation, expand independent interoperability/KATs (especially transport and HQC), run long fuzz campaigns and review supported platforms. Tests and SMT models are evidence but not substitutes. Do not mark the code audited or secure for production based on this internal review. 

## A-03 follow-up: RUSTSEC-2026-0620

The first advisory scan (48126384023) flagged curve25519-dalek 4.1.3 in core and fuzz; the HQC graph had zero matching vulnerabilities. The advisory of 2026-11-29 explicitly excludes X25519 x-only multiplication, but the affected version is removed rather than ignored. Replace x25519-dalek 2.0.1 with the patched curve25519-dalek 5.1.0, using its clamped Montgomery multiplication with zeroized secret buffers and constant-time all-zero rejection. Wire encoding unchanged; RFC 7748 agreement vector and low-order rejection tests added. Require fresh locked scans of all three graphs. https://rustsec.org/advisories/RUSTSEC-2026-0620.html
