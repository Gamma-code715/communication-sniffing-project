"""
test_factoring_timing.py - standalone timing check for the RSA factoring attack.

Generates a random 128-bit and 256-bit RSA semiprime (a product of two primes,
exactly like the keys the full cipher wraps), factors each with
factoring.factor_semiprime, verifies the result, and prints the elapsed time.

Run it directly:

    python test_factoring_timing.py

The 128-bit case works with the pure-Python fallback alone. The 256-bit case
needs yafu installed (see the README); without it you get a clear message and
that case is skipped, not a crash.
"""

from __future__ import annotations

import time

from Crypto.Util.number import getPrime

import factoring


def _semiprime(bits: int) -> int:
    """A product of two distinct primes, each about bits/2 long."""
    half = bits // 2
    p = getPrime(half)
    q = getPrime(half)
    while q == p:
        q = getPrime(half)
    return p * q


def _check(bits: int, timeout: int = 180) -> None:
    n = _semiprime(bits)
    print(f"\n{bits}-bit modulus ({n.bit_length()} bits actual): {n}")
    start = time.perf_counter()
    try:
        p, q = factoring.factor_semiprime(n, timeout=timeout)
    except FileNotFoundError as exc:
        print(f"  SKIPPED: {exc}")
        return
    except TimeoutError as exc:
        print(f"  TIMED OUT: {exc}")
        return
    elapsed = time.perf_counter() - start
    ok = p * q == n
    print(f"  p = {p}")
    print(f"  q = {q}")
    print(f"  product matches n: {ok}")
    print(f"  elapsed: {elapsed:.2f}s")
    assert ok, "factors do not multiply back to n"


if __name__ == "__main__":
    print(f"yafu found: {factoring._find_yafu() or 'no (fallback only, small keys)'}")
    _check(128)
    _check(256)
