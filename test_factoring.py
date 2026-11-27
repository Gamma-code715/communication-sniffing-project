"""
test_factoring.py - unit tests for the RSA factoring attack (factoring.py).

These run with no yafu installed: they cover the stdout parser, the small-key
pure-Python fallback, and the clear error a large key raises when yafu is
missing. The live yafu timing check is the separate test_factoring_timing.py.
"""

from __future__ import annotations

import unittest

from Crypto.Util.number import getPrime

import factoring


# A real yafu stdout snippet (trimmed) - the lines the parser must pick out.
_YAFU_OUTPUT = """\
starting SIQS on c77
==== sieving in progress ====
***factors found***

P39 = 250853973977758557976102271774913428171
P39 = 261984626452640856202523126297794403531

ans = 1
"""


class ParseFactors(unittest.TestCase):
    def test_pulls_the_two_primes(self):
        got = factoring._parse_factors(_YAFU_OUTPUT)
        self.assertEqual(got, sorted([250853973977758557976102271774913428171,
                                      261984626452640856202523126297794403531]))

    def test_accepts_prp_lines(self):
        out = "***factors found***\nPRP20 = 15918501216845500283\nP20 = 17744618850495536963\n"
        self.assertEqual(factoring._parse_factors(out),
                         sorted([15918501216845500283, 17744618850495536963]))

    def test_no_factor_lines_gives_empty(self):
        self.assertEqual(factoring._parse_factors("no factors here\nans = 1\n"), [])


class Fallback(unittest.TestCase):
    """Force the no-yafu path so these run whether or not yafu is installed."""

    def setUp(self):
        self._real_find = factoring._find_yafu
        factoring._find_yafu = lambda: None

    def tearDown(self):
        factoring._find_yafu = self._real_find

    def test_small_semiprime_factors_with_fallback(self):
        n = getPrime(40) * getPrime(40)          # below the 160-bit fallback limit
        p, q = factoring.factor_semiprime(n)     # pure-Python primefac
        self.assertEqual(p * q, n)

    def test_large_key_without_yafu_raises_filenotfound(self):
        n = getPrime(128) * getPrime(128)        # 256-bit: above the fallback limit
        with self.assertRaises(FileNotFoundError):
            factoring.factor_semiprime(n)


if __name__ == "__main__":
    unittest.main()
