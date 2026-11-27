"""
autokey.py (project v2) - the weak "simple cipher" mode and its cryptanalysis.

The AUTOKEY cipher is a classical polyalphabetic cipher. Here it runs byte-wise
(mod 256) so it can encrypt a whole WAV recording:

    keystream K = keyword  followed by  the plaintext itself
    C[i] = (P[i] + K[i]) mod 256      K[i] = keyword[i]      for i < len(keyword)
                                      K[i] = P[i - len(keyword)]  afterwards

There is NO key exchange and NO signature in this mode: the sender and receiver
share a typed passphrase (the keyword). That makes it a clean target for the
report's cryptanalysis section.

CRYPTANALYSIS (known-plaintext attack): every recording this app sends starts
with a standard 44-byte PCM WAV header. The header is fully predictable from the
message length and the audio format, so the attacker knows the first 44 bytes of
plaintext. For the true keyword length m, the first m keyword bytes are simply
`cipher[i] - header[i]`. The attacker tries each length, rebuilds the keyword,
and keeps the one whose decryption reproduces the whole known header - then the
autokey chain unrolls the rest of the message on its own.
"""

from __future__ import annotations

import struct

import numpy as np

COMMON_RATES = (44100, 48000, 32000, 24000, 22050, 16000, 11025, 8000)
# The keyword must be SHORTER than the 44-byte known header: that leaves header
# bytes past the keyword for the attack to verify against, so it cannot be fooled
# into "recovering" a keyword that simply absorbs the whole known window.
MAX_KEYLEN = 32
_HEADER_LEN = 44


def autokey_encrypt(keyword: bytes, data: bytes) -> bytes:
    if not 1 <= len(keyword) <= MAX_KEYLEN:
        raise ValueError(f"keyword must be 1..{MAX_KEYLEN} bytes")
    m, n = len(keyword), len(data)
    p = np.frombuffer(data, dtype=np.uint8).astype(np.int64)
    k = np.empty(n, dtype=np.int64)
    kw = np.frombuffer(keyword, dtype=np.uint8).astype(np.int64)
    k[:min(m, n)] = kw[:min(m, n)]
    if n > m:
        k[m:] = p[:n - m]                       # the plaintext becomes the key
    return ((p + k) % 256).astype(np.uint8).tobytes()


def autokey_decrypt(keyword: bytes, data: bytes) -> bytes:
    """Inverse of autokey_encrypt. Solved per keyword-position as an alternating
    cumulative sum, so even a long recording decrypts in one vectorised pass."""
    m, n = len(keyword), len(data)
    if not 1 <= m <= MAX_KEYLEN:
        raise ValueError(f"keyword must be 1..{MAX_KEYLEN} bytes")
    c = np.frombuffer(data, dtype=np.uint8).astype(np.int64)
    kw = np.frombuffer(keyword, dtype=np.uint8).astype(np.int64)
    out = np.empty(n, dtype=np.int64)
    for r in range(m):
        idx = np.arange(r, n, m)
        if idx.size == 0:
            continue
        signs = np.ones(idx.size, dtype=np.int64)
        signs[1::2] = -1
        s = np.cumsum(signs * c[idx]) - kw[r]   # out[r+k*m] = signs[k] * s[k]
        out[idx] = (signs * s) % 256
    return out.astype(np.uint8).tobytes()


# ---------------------------------------------------------------------------
# The known plaintext: a standard 44-byte PCM WAV header
# ---------------------------------------------------------------------------
def wav_header(data_len: int, rate: int, channels: int = 1, bits: int = 16) -> bytes:
    byte_rate = rate * channels * bits // 8
    block_align = channels * bits // 8
    return (b"RIFF" + struct.pack("<I", 36 + data_len) + b"WAVE"
            + b"fmt " + struct.pack("<IHHIIHH", 16, 1, channels, rate,
                                    byte_rate, block_align, bits)
            + b"data" + struct.pack("<I", data_len))


def break_autokey(ciphertext: bytes, rates=COMMON_RATES, max_keylen: int = MAX_KEYLEN):
    """Returns (keyword, plaintext, keylen, rate) if the keyword is recovered,
    else None. Pure known-plaintext attack on the WAV header - no key needed."""
    n = len(ciphertext)
    if n < 44:
        return None
    data_len = n - _HEADER_LEN                   # autokey keeps the length
    for rate in rates:
        hdr = wav_header(data_len, rate)
        cap = min(max_keylen, _HEADER_LEN - 1)
        for m in range(1, cap + 1):
            keyword = bytes((ciphertext[i] - hdr[i]) % 256 for i in range(m))
            # verify the WHOLE known header: bytes past the keyword are checked
            # through the autokey chain, so a wrong length cannot pass.
            if autokey_decrypt(keyword, ciphertext[:_HEADER_LEN]) == hdr:
                return keyword, autokey_decrypt(keyword, ciphertext), m, rate
    return None
