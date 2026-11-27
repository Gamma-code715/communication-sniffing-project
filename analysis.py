"""
analysis.py - cryptanalysis helpers used by the MITM (and for report charts).

* Statistical attack : byte histogram, Shannon entropy, chi-square vs uniform
* Pattern attack     : hex dump, look for known plaintext markers ("RIFF", "WAVE")
* Brute-force attack : real trial decryptions with random keys, measured rate,
                       extrapolated time to search the key space
"""

from __future__ import annotations

import os
import time

import numpy as np
from Crypto.Cipher import AES, DES

SECONDS_PER_YEAR = 365.25 * 24 * 3600
AGE_OF_UNIVERSE_YEARS = 1.38e10


def byte_histogram(data: bytes) -> np.ndarray:
    return np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)


def shannon_entropy(data: bytes) -> float:
    """Bits per byte: 8.0 = indistinguishable from random."""
    if not data:
        return 0.0
    p = byte_histogram(data) / len(data)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def chi_square_uniform(data: bytes) -> float:
    """~255 for random data; much larger for structured data like audio."""
    if not data:
        return 0.0
    hist = byte_histogram(data).astype(np.float64)
    expected = len(data) / 256.0
    return float(((hist - expected) ** 2 / expected).sum())


def hexdump(data: bytes, length: int = 128, width: int = 16) -> str:
    lines = []
    for off in range(0, min(len(data), length), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hx:<{width * 3}} {asc}")
    return "\n".join(lines)


def find_plaintext_markers(data: bytes) -> list[str]:
    return [m.decode() for m in (b"RIFF", b"WAVE", b"fmt ", b"data") if m in data]


def format_years(years: float) -> str:
    if years < 1 / 365.25:
        return f"{years * SECONDS_PER_YEAR / 3600:.1f} hours"
    if years < 1:
        return f"{years * 365.25:.1f} days"
    if years < 1e6:
        return f"{years:,.0f} years"
    return f"{years:.2e} years ({years / AGE_OF_UNIVERSE_YEARS:.1e} x age of universe)"


def brute_force_demo(ciphertext: bytes, seconds: float = 3.0) -> dict:
    """Tries random (AES, DES) key pairs against the first block of the
    intercepted ciphertext; a hit would decrypt to the WAV magic 'RIFF'.

    Layout: AES-IV(16) | AES-CT ...  and AES plaintext = DES-IV(8) | DES-CT ...
    """
    if len(ciphertext) < 32:
        raise ValueError("ciphertext too short")
    aes_iv, block = ciphertext[:16], ciphertext[16:32]
    tries, found = 0, None
    t0 = time.perf_counter()
    deadline = t0 + seconds
    while found is None and time.perf_counter() < deadline:
        for _ in range(500):
            ak, dk = os.urandom(16), os.urandom(8)
            inner = AES.new(ak, AES.MODE_CBC, aes_iv).decrypt(block)
            pt = DES.new(dk, DES.MODE_CBC, inner[:8]).decrypt(inner[8:16])
            tries += 1
            if pt[:4] == b"RIFF":
                found = (ak.hex(), dk.hex())
                break
    elapsed = time.perf_counter() - t0
    rate = tries / elapsed if elapsed else float("inf")
    # average-case search = half the key space
    return {
        "tries": tries,
        "seconds": elapsed,
        "rate": rate,
        "found": found,
        "des_only_years": 2 ** 55 / rate / SECONDS_PER_YEAR,
        "aes_only_years": 2 ** 127 / rate / SECONDS_PER_YEAR,
        "des_plus_aes_years": 2 ** 183 / rate / SECONDS_PER_YEAR,
    }
