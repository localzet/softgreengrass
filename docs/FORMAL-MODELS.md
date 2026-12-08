# Formal verification: initial model checks

Independent research verifier, not a proof of the complete Rust implementation. Python/Z3 4.15.4 checks counterexample unsatisfiability, with satisfiable assumptions checked first, and a 30-second limit per solver query. SAT or UNKNOWN fails CI. The Python verifier, model translation, SMT solver, arithmetic semantics and CI environment are trusted; no independently checked proof certificates are emitted.

## Scope and correspondence

| Model | Code correspondence | What is checked |
|---|---|---|
| Pseudo-Mersenne field folds | src/field.rs fold/reduce | both exact field sizes: two-fold bounds, congruence with explicit quotient and canonical result, actual 18-limb bit extraction |
| Word arithmetic | src/field.rs mul/subtract_modulus/reduce | u128 accumulator bound given product/carry bounds, one-word subtraction/borrow, mask selection |
| GF(256) | src/threshold.rs mul/weights/evaluate | symbolic equivalence of translated 8-step multiplication and independent polynomial reduction; all 255 nonzero inverses and all 65519 subsets of size 2..16 for Lagrange moments |
| Geometry | src/lib.rs Header; src/multiverse.rs Geometry; src/share_auth.rs | conservative size bounds with symbolic record count and maximal coefficients; maximum share-auth polynomial degree and substitution union bound |
| One-attempt lifecycle | src/container.rs burn/seal_prepared; src/share_auth.rs burn_ticket/recover | inductive abstract one-use invariant and failure-to-start rule |
| Version state | src/version_guard.rs accept/open | abstract monotonic bounded head, next-only transition, pinned signer/predecessor predicates, no wrap, publication gate |

The two-fold theorem takes an exact split x=lo+2^k hi and an exact split of the first fold, then proves a canonical remainder and explicit integer quotient. Bit slicing uses a symbolic 1152-bit input. This does not yet verify the complete Rust schoolbook loops, carry propagation, memory safety of dependencies, Rust-to-machine compilation or timing. The per-word model assumes the mathematical product bound, not a proof of the full multiplication routine. Existing BigUint differential tests remain a separate check.

For interpolation, the independently constructed GF table is exhaustive over all byte inputs; the SMT multiplication translation matches that polynomial operation. For each distinct subset X of indices 1..16, verify the weights recover the constant monomial and annihilate all powers 1..|X|-1. By linearity, the moments imply recovery for arbitrary secret bytes and coefficient vectors. A separate Rust unit test exhausts all 65,536 actual multiplication inputs against independent polynomial reduction and all 255 inverses. Integration tests exercise all 54 SGG4 and 352 SGG3 geometry extrema (min/max block counts for every permitted public block size/suite or slot count). SMT size checks use conservative linear upper envelopes, not a proof of the Rust size formulas; the finite boundary tests separately check those formulas against u128. This finite check is not a machine proof of the subthreshold entropy theorem, implementation randomness or secrecy. The rank argument in ABSOLUTE-THRESHOLD.md remains mathematical.

Lifecycle uses a single durable non-rollbackable serialized ledger, and conservatively models a requested reservation as burned even on failure. It proves an inductive invariant for the modeled transition, not that create_new/fsync survive all real crashes or that rollback/cloning is impossible. Version transitions assume authentic signature/digest predicates, exact predecessor and serialized atomic commit. The publication gate is a specification-level implication, not a proof that every Rust exit path enforces it. The model excludes compromised authorities, filesystem rollback, denial of service and withholding of newer revisions.

## Reproduce

From repository root, with an isolated Python environment:

```sh
python3 -m venv .venv-proof
.venv-proof/bin/pip install -r verification/requirements.txt
.venv-proof/bin/python verification/check_models.py
```

CI runs on changes to source or verification, and stores the result log. Run ordinary Rust tests and fuzz tests separately. Next: proof of full limb algorithm and Rust refinement (including parse and publication paths), machine-checked information-theoretic and cryptographic games, concurrency/crash model, assembly/timing analysis and independent review. This is not a production assurance or release gate waiver.
