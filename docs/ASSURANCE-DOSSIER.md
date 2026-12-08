# Security Assurance Dossier (internal evidence, not independent audit)

The machine-readable claim map in verification/assurance_claims.json links
19 claims to implementation, specification, tests and model files. It covers
all nine SGG4 suites and seven CBOM extensions; isolated HQC is explicitly
outside the shipped binary. Each claim has an evidence classification,
assumptions and limitations. The ten open risks have exit criteria, not
promises or automatic closure. The independent-review and public-release
gates remain false.

## Review sequence

1. Review SECURITY.md, FORMAT.md, RELEASE-GATES.md and the claim map before
   accepting any claims. Distinguish standard primitive properties from
   conditional reductions, ideal entropy arguments, SMT model checks and
   empirical tests. A category-5 primitive or a large key does not establish
   that security level for a composite. Check all public verifiers and
   correlated primitives for leakage and chosen-key attacks.
2. Review exact field arithmetic, key lifecycle, parser bounds, entropy
   provenance, record/tag comparisons and publication paths. Reproduce
   independent vectors and negative tests; retain mixed-snapshot and
   unauthenticated-share counterexamples as limitations, not bugs hidden by
   changing test expectations.
3. Review transport and signature transcripts, identity trust and downgrade
   policy, and VERSION-GUARD/OTP assumptions including clone/rollback/crash
   behavior. Review ORAM and MULTIVERSE scope independently.
4. Review compiler and architecture-specific leakage, dependency source,
   FIPS/algorithm conformance (not validation certification), native
   libraries and supply chain. Repeat meaningful timing experiments on
   controlled hardware; non-crossing of a statistical threshold is not proof.
5. Produce an independent report with exact source SHA, reviewer identity,
   reproducible findings, severity and remediation verification. Do not
   close a risk based solely on a successful internal CI run.

## Reproduce the evidence index

From the exact clean Git checkout, Python >=3.11:

```sh
python3 verification/test_assurance_dossier.py
python3 verification/assurance_dossier.py --out /tmp/sgg-assurance-new
```

The output directory must not already exist. The generator enumerates every
tracked regular blob at HEAD, compares worktree bytes to the actual Git blob,
and records its SHA-256, Git blob ID, mode and length. It rejects symlinks,
submodules, dirty tracked files and missing claim references. It emits
source-manifest.json, assurance.json and a readable ASSURANCE.md. The CI
artifact is an exact-source snapshot index, not a signed report; independently
authenticate the commit and artifact source. Untracked files are not included
or treated as build evidence. It does not execute build scripts or retrieve
historical logs. Historical run references retain their own commit IDs;
their existence/results were inspected during internal review, not asserted
by the generator. Rerun the relevant CI for any new candidate. CI validates
the structure and byte bindings, not the truth of each claim or complete
security coverage. It cannot certify independent review.

## Deliverables to an external auditor

Provide exact source, format specifications, assurance artifact, SBOM/CBOM,
third-party inventory, actual test/fuzz/model/benchmark artifacts and
candidate provenance when issued. For scientific claims, provide the original
SGG3 and SGG4 papers separately (not included by this generator), including
assumptions and unresolved hypotheses; this index is not their replacement.
Do not transmit real keys or private data. The auditor can report
findings independently under the proposed research license once adopted.
No publication, license adoption, independent audit or stable release is
performed by generating this dossier.

Quantitative accounting is linked as SAD-19; see SECURITY-BOUNDS.md. Its arithmetic verification does not close composition risk R-01.
