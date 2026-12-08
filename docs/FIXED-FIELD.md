# Fixed-width prime-field arithmetic

The ABSOLUTE suites and one-time share authentication previously used num-bigint BigUint on secret field elements. This revision replaces all production field arithmetic and canonical decoding with a private fixed-width implementation; BigUint is a test-only oracle. All existing encodings, formulas, tag lengths, entropy consumption and suite IDs are preserved. No new dependencies.

## Representation and bounds

For p=2^k-c use N little-endian 64-bit limbs: (k,c,N)=(255,19,4) or (521,1,9). Canonical inputs are in [0,p). Byte encodings remain 32 or 66 bytes big endian. Products use schoolbook multiplication with fixed N*N 64x64->128-bit operations and fixed carry handling. Each inner accumulator is <= (2^64-1)^2+2*(2^64-1)=2^128-1. The output is stored in a fixed 18-limb buffer.

For x<p^2 (including sums), split at k bits and fold x0+c*x1, congruent to x modulo p. Because x0<2^k and x1<2^k, first fold is <(c+1)*2^k. Its high part is <=c, so second fold is <2^k+c^2. For these two primes this fits N limbs and is <2p. Subtract p once; use the final borrow to select original or difference by a bit mask. No division, data-dependent loop bounds, lookup tables indexed by secret data or variable-length normalization in the arithmetic core. Canonical parsing uses a full-width subtraction, then returns validity; length checks and rejected malformed inputs are explicit public API behavior. Rejection sampling retains variable iteration count (required for unbiased sampling); do not claim constant-time entropy acquisition.

Horner evaluation retains v=(v+x_i)*a mod p with no constant message term, then adds z. ABSOLUTE passes one concatenated R||C component. SHARE-AUTH passes the public prefix, share header, and each record-key-sized segment separately; component padding is unchanged. Field elements and fixed array scratch are wrapped in Zeroizing. Compiler temporaries, registers, copies, OS paging and backend internals are not guaranteed erased.

## Validation and limitations

Differential tests compare addition and multiplication for 25 edge pairs and 2048 deterministic pseudorandom pairs per field against BigUint; test canonical boundaries and invalid keys; compare 25 multi-component polynomial cases per field including empty, short, exact and partial chunks. Existing published vectors, Python/OpenSSL container interoperability at all block sizes, threshold recovery and authentication tests remain required. These are functional checks, not a proof of implementation correctness.

Fixed operation count at the Rust source level is not proof of constant-time machine code. Optimizer transformations, architecture-dependent integer multiplication, compiler versions, memory access patterns outside this module, key parsing failure behavior, and I/O can leak. No cycle-level analysis, assembly audit, dudect-style statistical test, formal verification or independent cryptographic audit has been performed. No claim that all SOFTGREENGRASS is constant-time. In particular variable-time state in other primitives and ORAM remains outside this change. Before release, review the generated code on supported architectures, perform timing leakage testing, and independently audit both correctness and memory handling.
