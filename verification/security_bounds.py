"""Exact arithmetic for restricted security terms, NOT concrete security claims.

All probability outputs are rational upper bounds in explicitly stated ideal
games. No real PRF/PRP, KEM, signature, AEAD or quantum advantage is estimated.
"""
import argparse
from fractions import Fraction
import json
import math
from pathlib import Path

BLOCKS = (4096, 65536, 1048576)
MAX_N = (1 << 20) - 1
FIELDS = {255: ((1 << 255) - 19, 31, 32), 521: ((1 << 521) - 1, 64, 66)}
MAX_BUDGET = 1 << 64

def check_int(n, low, high, name):
    if type(n) is not int or not low <= n <= high:
        raise ValueError(f"{name} outside permitted interval")

def ceildiv(n, d):
    return (n + d - 1) // d

def probability(n, d):
    return min(Fraction(1), Fraction(n, d))

def encode(p):
    # Floating log is display only; all comparisons use exact fractions.
    return {"numerator": str(p.numerator), "denominator": str(p.denominator),
            "negative_log2_approx": round(math.log2(p.denominator)-math.log2(p.numerator), 8) if p else None}

def geometry(b, n):
    if b not in BLOCKS or type(b) is not int:
        raise ValueError("invalid SGG4 block size")
    check_int(n,1,MAX_N,"payload blocks")
    return n+1

def absolute(b, n, field, attempts):
    r = geometry(b,n)
    check_int(attempts,0,MAX_BUDGET,"verification attempts")
    p,w,t = FIELDS[field]
    d = ceildiv(b+72,w)
    # attempts count candidate record substitutions, not files or bytes.
    # first-success union bound in a classical verification game, with
    # one honest transcript per secret, uniform independent keys, no leakage.
    return {"field_bits":field, "degree":d, "record_key_bytes":b+2*t,
            "object_key_envelope_bytes":72+r*(b+2*t),
            "attempts":attempts, "ideal_record_substitution_union":encode(probability(attempts*d,p))}

def share_auth(b,n,field,threshold):
    r=geometry(b,n)
    check_int(threshold,2,16,"threshold")
    _,_,t=FIELDS[field]
    p=FIELDS[521][0]
    d=ceildiv(160,64)+ceildiv(112,64)+r*ceildiv(b+2*t,64)
    return {"field_bits_of_otp":field,"threshold":threshold,"degree":d,
            "ideal_one_ticket_substitution_union":encode(probability(threshold*d,p))}

def fortress(b,n,attempts):
    r=geometry(b,n)
    check_int(attempts,0,MAX_BUDGET,"verification attempts")
    q=r*(b//16)
    return {"records_per_object":r,
            "stream_calls_per_fortress_key":{"kmac":r*(b//4096),"hmac":r*(b//64),"aes_ctr_blocks":q},
            "tag_calls_per_fortress_key_per_branch":r,
            "aes_ctr_ideal_prp_prf_switching_encryption_only":encode(probability(q*(q-1),1<<129)),
            "ideal_random_tag_guessing_single_512_bit_branch":encode(probability(attempts,1<<512)),
            "ideal_random_tag_guessing_two_512_bit_branches":encode(probability(attempts,1<<1024)),
            "ideal_random_tag_guessing_single_128_bit_branch":encode(probability(attempts,1<<128)),
            "ideal_random_tag_guessing_three_independent_branches":encode(probability(attempts,1<<1152)),
            "siv_inner_calls_per_key":{"synthetic_iv_per_branch":r,"kmac_stream":r*(b//4096),"hmac_stream":r*(b//64)},
            "siv_ideal_collision_distinct_inputs_conservative":encode(probability(r*(r-1),1<<513)),
            "siv_outer_plaintext_bytes_per_record":b+64}

def report(b,n,attempts,threshold,objects):
    r=geometry(b,n)
    check_int(objects,1,MAX_BUDGET,"objects")
    # Random object IDs are 256-bit; bound ID collision only. Not a
    # necessary/sufficient condition for key/nonce reuse; keys separate.
    return {"schema":1,"status":"restricted ideal terms; no concrete or quantum security level",
            "block_bytes":b,"payload_blocks":n,"records_including_metadata":r,
            "payload_capacity_bytes":b*n,"record_attempt_budget":attempts,
            "independent_random_object_ids":objects,
            "id_collision_union":encode(probability(objects*(objects-1),1<<257)),
            "absolute":[absolute(b,n,k,attempts) for k in FIELDS],
            "share_auth":[share_auth(b,n,k,threshold) for k in FIELDS],
            "fortress":fortress(b,n,attempts),
            "standard_aead_geometry":{"core_plaintext_bytes":b,"aad_bytes":72,
               "nonce_bytes":12,"tag_bytes":16,"distinct_encryption_nonces":r,
               "core_stream_chacha_payload_blocks_per_record":ceildiv(b,64),
               "core_siv_and_outer_max_plaintext_bytes":b+64},
            "not_quantified":["concrete PRF/PRP advantages","adaptive CCA/Q2 composition",
                              "real AEAD forgery bounds","KEM and signature advantages",
                              "entropy quality","side channels","multi-user concrete security"]}

def verify_extrema():
    # Exact integer comparisons, no floating point proof decisions.
    rows=[]
    for b in BLOCKS:
        for n in (1,MAX_N):
            for k,(p,w,t) in FIELDS.items():
                a=absolute(b,n,k,1<<32)
                bound=Fraction(int(a["ideal_record_substitution_union"]["numerator"]),
                               int(a["ideal_record_substitution_union"]["denominator"]))
                assert bound < Fraction(1,1<<(474 if k==521 else 207))
                s=share_auth(b,n,k,16)
                assert s["degree"] < 1<<35
                assert 16*s["degree"]*(1<<481) < FIELDS[521][0]
            q=(n+1)*(b//16)
            assert q<=1<<36 and q*(q-1)<1<<72
            assert (n+1)*((n+1)-1)<1<<40
            assert b+64<=1<<21
            rows.append(report(b,n,1<<32,16,1<<32))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--block",type=int,default=1048576)
    parser.add_argument("--blocks",type=int,default=MAX_N)
    parser.add_argument("--attempts",type=int,default=1<<32)
    parser.add_argument("--threshold",type=int,default=16)
    parser.add_argument("--objects",type=int,default=1<<32)
    parser.add_argument("--out",type=Path)
    args=parser.parse_args()
    extrema=verify_extrema()
    result={"selected":report(args.block,args.blocks,args.attempts,args.threshold,args.objects),
            "extrema":extrema}
    raw=json.dumps(result,indent=2,sort_keys=True)+"\n"
    if args.out:
        args.out.write_text(raw)
    else:
        print(raw,end="")
    print("PASS: 6 geometry extrema; exact rational ideal terms only",flush=True)

if __name__=="__main__":
    main()
