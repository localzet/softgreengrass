# Candidate artifact verification and provenance

No release, tag, or licensing decision is made here. Public provenance is metadata about a CI build, not a publication of the archive or independent cryptographic review.

Normal native packaging runs remain read-only. Each platform additionally inspects the actual generated archive and runs synthetic negative tests. The inspector compares both sidecar checksums, expected full commit and target, compiler, binary, license identifier and exact license/lockfile hashes, canonical allowed member paths, required docs and exact source documentation against the checked-out tree. It bounds the full compressed and decompressed snapshot (64 MiB each), including tar metadata, and does not extract or execute untrusted paths. It is an inspector for the project's own package layout, not a general archive sandbox. Checksums and embedded metadata alone are not authenticated: an attacker can replace both archive and checksums.

An explicit manual dispatch on the original repository's main branch with attest=true is required to enable the provenance job. It waits for all three native builds (including large-file tests), downloads only this run's candidate artifacts, rechecks all three archives against the event SHA and source tree, and generates SLSA build provenance using the pinned GitHub actions/attest release. Only that job receives id-token and attestations write permissions. Pull requests, branch pushes and default manual dispatch never attest. The job then verifies the signed statements for each archive, pinning repository, workflow, source ref, source digest and GitHub-hosted runner policy. The signed bundle and verification JSON are retained as CI artifacts. This job does not establish that other workflows passed or that the owner approved a release; those gates still apply independently.

## Verify a candidate

Obtain the expected full commit SHA independently from the reviewed source, and download the archive, both sidecars and the signed bundle from the appropriate successful run. Do not execute the binary until provenance is verified. For example (substitute actual archive path and full SHA):

```sh
python3 verification/verify_candidate.py "$ARCHIVE" --commit "$SHA" --target aarch64-apple-darwin
gh attestation verify "$ARCHIVE" \
  --repo localzet/softgreengrass \
  --signer-workflow localzet/softgreengrass/.github/workflows/research-candidate.yml \
  --source-ref refs/heads/main --source-digest "$SHA" \
  --deny-self-hosted-runners
```

With a downloaded signed bundle, add --bundle attestation.jsonl to verification (online trust-root retrieval may still occur; this is not a full offline trust setup). Use a trusted copy of the verifier, not one taken from an unverified archive. Only run the provenance workflow after reviewing its exact main commit. No signing key is stored in this repository; GitHub/Sigstore OIDC and trust infrastructure are dependencies of this provenance model. These signatures are not claimed to be post-quantum; provenance is distinct from SGG4 ML-DSA-87 payload signatures. No SLSA level, publisher identity beyond workflow policy, SBOM, or vulnerability-free claim.

References: https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations and https://cli.github.com/manual/gh_attestation_verify.
