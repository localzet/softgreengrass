"""SMT proof obligations for explicit SGG arithmetic and state models.

A successful check means UNSAT of a negated claim under satisfiable assumptions.
This is not source-level verification of Rust or a verified compiler.
"""
from functools import reduce
from itertools import combinations
from operator import xor
from z3 import (
    And, BitVec, BitVecVal, Bool, Extract, If, Implies, Ints, LShR,
    Not, Or, Solver, ULT, ZeroExt, get_version_string, sat, unsat,
)

checks = 0


def prove(name, assumptions, claim):
    global checks
    solver = Solver()
    solver.set(timeout=30000)
    solver.add(*assumptions)
    if solver.check() != sat:
        raise RuntimeError(f"{name}: premises unsatisfiable or unknown")
    solver.add(Not(claim))
    result = solver.check()
    if result != unsat:
        detail = solver.model() if result == sat else solver.reason_unknown()
        raise RuntimeError(f"{name}: {result}: {detail}")
    checks += 1
    print(f"UNSAT {name}", flush=True)


def field(k, c, limbs):
    q = 1 << k
    p = q - c
    lo, hi, lo1, hi1 = Ints("lo hi lo1 hi1")
    f = lo + c * hi
    # Euclidean splits of the original input and first fold.
    # hi < q is implied by x < p^2 < q^2.
    assumptions = [0 <= lo, lo < q, 0 <= hi, hi < q,
                   0 <= lo1, lo1 < q, hi1 >= 0, f == lo1 + q * hi1]
    x = lo + q * hi
    g = lo1 + c * hi1
    r = If(g >= p, g - p, g)
    prove(f"F{k}: first fold bound", assumptions, And(f >= 0, f < (c + 1) * q))
    prove(f"F{k}: second fold bound", assumptions,
          And(hi1 <= c, g >= 0, g < q + c*c, g < 2*p, g < (1 << (64*limbs))))
    # Explicit quotient witness; no solver-dependent nonlinear modular theorem.
    quotient = hi + hi1 + If(g >= p, 1, 0)
    prove(f"F{k}: canonical congruent remainder", assumptions,
          And(0 <= r, r < p, x == r + p * quotient, quotient >= 0))

    # Actual bit slicing expression from field.rs::fold, for each limb,
    # including the top-word mask. Prove against a single full-width shift.
    wide = BitVec(f"wide{k}", 64 * 18)
    shift = k - 64 * (limbs - 1)
    def word(i):
        return Extract(64*i + 63, 64*i, wide)
    terms = []
    for i in range(limbs):
        high = LShR(word(limbs - 1 + i), shift) | (word(limbs + i) << (64 - shift))
        target = Extract(k + 64*i + 63, k + 64*i, wide)
        terms.append(high == target)
        low = word(i) & ((1 << shift)-1) if i == limbs-1 else word(i)
        target_low = Extract(64*i+63, 64*i, wide & (q-1))
        terms.append(low == target_low)
    prove(f"F{k}: full-width fold bit extraction", [], And(*terms))


def word_arithmetic():
    radix = 1 << 64
    prod, digit, carry = Ints("prod digit carry")
    prove("schoolbook accumulator fits u128",
          [0 <= prod, prod <= (radix-1)**2,
           0 <= digit, digit < radix, 0 <= carry, carry < radix],
          And(prod + digit + carry >= 0, prod + digit + carry < radix**2))
    a, b = BitVec("a", 64), BitVec("b", 64)
    cin = BitVec("cin", 64)
    d = a - b
    low = d - cin
    borrow = Or(ULT(a, b), ULT(d, cin))
    wide = ZeroExt(1, a) - ZeroExt(1, b) - ZeroExt(1, cin)
    prove("two-stage 64-bit subtraction and borrow", [Or(cin == 0, cin == 1)],
          And(low == Extract(63, 0, wide), borrow == (Extract(64, 64, wide) == 1)))
    mask = -(BitVecVal(1, 64) ^ cin)
    prove("masked subtraction selection", [Or(cin == 0, cin == 1)],
          ((a & mask) | (b & ~mask)) == If(cin == 0, a, b))


def gf_source(a, b):
    # Direct 8-bit translation of threshold.rs::mul.
    out = BitVecVal(0, 8)
    for _ in range(8):
        out = out ^ (a & -(b & 1))
        a = (a << 1) ^ (0x1b & -LShR(a, 7))
        b = LShR(b, 1)
    return out


def gf_reference(a, b):
    # Independent carryless polynomial product then long division by 0x11b.
    a = ZeroExt(8, a)
    out = BitVecVal(0, 16)
    for i in range(8):
        out = out ^ If(Extract(i, i, b) == 1, a << i, BitVecVal(0, 16))
    for i in range(14, 7, -1):
        out = out ^ If(Extract(i, i, out) == 1,
                       BitVecVal(0x11b << (i-8), 16), BitVecVal(0, 16))
    return Extract(7, 0, out)


def mul(a, b):
    v = 0
    for i in range(8):
        if b & (1 << i):
            v ^= a << i
    for i in range(14, 7, -1):
        if v & (1 << i):
            v ^= 0x11b << (i-8)
    return v


def sharing():
    a, b = BitVec("gf_a", 8), BitVec("gf_b", 8)
    prove("GF256 source multiplication equals polynomial reduction", [],
          gf_source(a, b) == gf_reference(a, b))
    table = [bytes(mul(i, j) for j in range(256)) for i in range(256)]
    inv = [0] + [table[i].index(1) for i in range(1, 256)]
    # Exhaust every permitted interpolation set, not just 3-of-5.
    # Verify moments sum(w*x^j) = 1 for j=0, 0 for 1<=j<t.
    # Linearity then gives recovery for every byte polynomial.
    powers = [[1]*16 for _ in range(17)]
    for x in range(1, 17):
        for j in range(1, 16):
            powers[x][j] = table[powers[x][j-1]][x]
    total = 0
    for t in range(2, 17):
        for xs in combinations(range(1, 17), t):
            weights = []
            for x in xs:
                num = den = 1
                for y in xs:
                    if x != y:
                        num = table[num][y]
                        den = table[den][x ^ y]
                assert den != 0
                weights.append(table[num][inv[den]])
            for j in range(t):
                moment = reduce(xor, (table[w][powers[x][j]] for x,w in zip(xs,weights)), 0)
                assert moment == (1 if j == 0 else 0), (xs, j)
            total += 1
    assert total == 2**16 - 17
    print(f"EXHAUSTIVE GF256: 255 inverses; {total} interpolation subsets", flush=True)


def geometry():
    # Bound size formulas with a symbolic record count; relax B+tag to
    # its maximum, then prove the largest possible expression fits u64.
    n, record, size = Ints("n record size")
    for limit, overhead, bound, name in (
        ((1 << 20)-1, 272, 41, "SGG4 object"),
        ((1 << 20)-1, 132, 41, "SGG4 absolute envelope"),
        (1 << 20, 128, 47, "SGG3 object"),
    ):
        bmax = (1 << 22) if name.startswith("SGG3") else (1 << 20)
        multiplier = 16 if name.startswith("SGG3") else 1
        # Both formulas are nonnegative and monotonic; the largest
        # coefficients provide a conservative linear upper bound.
        max_size = (96 + multiplier * (320 + n*(bmax+overhead))
                    if multiplier == 16 else 72 + (n+1)*(bmax+overhead))
        prove(name + " size bound", [n >= 1, n <= limit, record >= 0,
                                    size >= 0, size <= max_size],
              And(size >= 0, size < (1 << bound)))
    d = 5 + (n+1)*(((1 << 20)+132+63)//64)
    prove("SHARE-AUTH maximum polynomial degree and union bound",
          [n >= 1, n < (1 << 20)],
          And(d < (1 << 35), 16*d*(1 << 481) < ((1 << 521)-1)))


def states():
    # Abstract serialized create_new + durable non-rollbackable ledger.
    # 'started' is cryptographic use after the burn has completed; failed
    # attempts after burn may still consume the ticket without starting.
    burned = Bool("burned")
    used = Ints("used")[0]
    request = Bool("request")
    durable = Bool("durable")
    start = And(request, Not(burned), durable)
    next_burned = Or(burned, request)
    next_used = used + If(start, 1, 0)
    invariant = And(used >= 0, used <= 1, Implies(used == 1, burned))
    prove("OTP/share ticket invariant preserved", [invariant],
          And(next_used >= 0, next_used <= 1,
              Implies(next_used == 1, next_burned)))
    prove("consumed ticket cannot start another use", [invariant, burned], Not(start))
    prove("failed durable burn cannot begin cryptographic use", [Not(durable)], Not(start))

    # VERSION-GUARD models a pinned authority and exact predecessor,
    # with an atomic serialized commit. Signature/hash verification are
    # predicates, not proved by this state model.
    cur, candidate = Ints("cur candidate")
    maximum = (1 << 64) - 1
    trusted, predecessor, distinct, committed = [
        Bool(x) for x in ("trusted", "predecessor", "distinct", "committed")
    ]
    accepted = And(trusted, predecessor, distinct, cur < maximum, candidate == cur+1)
    advance = And(accepted, committed)
    after = If(advance, candidate, cur)
    bounds = [0 <= cur, cur <= maximum, 1 <= candidate, candidate <= maximum]
    prove("guard monotonic and bounded", bounds, And(cur <= after, after <= maximum))
    prove("guard rejects replay and gaps", bounds + [candidate != cur+1], Not(accepted))
    prove("guard rejects invalid signer or predecessor", bounds + [Or(Not(trusted),Not(predecessor))],
          Not(accepted))
    prove("guard saturates without wrap", bounds + [cur == maximum], Not(accepted))
    prove("guard commit advances exactly one", bounds + [advance], after == cur+1)
    # Publication gate models success of all preceding checks; explicitly
    # not an assertion that the filesystem or API enforces this model.
    records, digest, publish = [Bool(x) for x in ("records", "digest", "publish")]
    prove("guard publication gate", [publish == And(records, digest), publish],
          And(records, digest))


if __name__ == "__main__":
    print(f"Z3 {get_version_string()}", flush=True)
    field(255, 19, 4)
    field(521, 1, 9)
    word_arithmetic()
    sharing()
    geometry()
    states()
    print(f"PASS: {checks} SMT obligations and exhaustive interpolation checks", flush=True)
