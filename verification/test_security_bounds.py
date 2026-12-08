"""Arithmetic regressions; not cryptographic security proofs."""
from fractions import Fraction
import unittest
from security_bounds import absolute, share_auth, fortress, report, verify_extrema, MAX_N, FIELDS

def frac(row):
    return Fraction(int(row["numerator"]),int(row["denominator"]))

class BoundsTests(unittest.TestCase):
    def test_absolute_exact(self):
        for k,d in ((255,33828),(521,16386)):
            r=absolute(1048576,MAX_N,k,1<<32)
            self.assertEqual(r["degree"],d)
            self.assertEqual(frac(r["ideal_record_substitution_union"]),Fraction((1<<32)*d,FIELDS[k][0]))

    def test_share_exact(self):
        r=share_auth(1048576,MAX_N,521,16)
        self.assertEqual(r["degree"],5+(1<<20)*16387)
        self.assertLess(frac(r["ideal_one_ticket_substitution_union"]),Fraction(1,1<<481))

    def test_fortress_counts(self):
        f=fortress(1048576,MAX_N,1<<32)
        self.assertEqual(f["stream_calls_per_fortress_key"],{"kmac":1<<28,"hmac":1<<34,"aes_ctr_blocks":1<<36})
        self.assertEqual(frac(f["aes_ctr_ideal_prp_prf_switching_encryption_only"]),Fraction((1<<36)*((1<<36)-1),1<<129))
        self.assertEqual(frac(f["ideal_random_tag_guessing_two_512_bit_branches"]),Fraction(1,1<<992))
        self.assertEqual(frac(f["ideal_random_tag_guessing_single_128_bit_branch"]),Fraction(1,1<<96))

    def test_siv_collision(self):
        f=fortress(4096,MAX_N,1)
        self.assertEqual(frac(f["siv_ideal_collision_distinct_inputs_conservative"]),Fraction((1<<20)*((1<<20)-1),1<<513))

    def test_zero_attempts_and_one_id(self):
        r=report(4096,1,0,2,1)
        self.assertEqual(frac(r["id_collision_union"]),0)
        self.assertEqual(frac(r["absolute"][0]["ideal_record_substitution_union"]),0)
        self.assertIsNone(r["id_collision_union"]["negative_log2_approx"])

    def test_id_collision(self):
        r=report(4096,1,1,2,1<<32)
        self.assertEqual(frac(r["id_collision_union"]),Fraction((1<<32)*((1<<32)-1),1<<257))

    def test_invalid_budget(self):
        for args in ((1,1,1,2,1),(4096,0,1,2,1),(4096,MAX_N+1,1,2,1),
                     (4096,1,-1,2,1),(4096,1,1,17,1),(4096,1,1,2,0),
                     (4096,1,1<<65,2,1),(4096,1,True,2,1)):
            with self.assertRaises(ValueError):
                report(*args)

    def test_extrema(self):
        self.assertEqual(len(verify_extrema()),6)

if __name__=="__main__":
    unittest.main()
