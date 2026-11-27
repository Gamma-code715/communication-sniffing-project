"""
factoring.py (project v2) - factor a weak RSA modulus so the MITM can rebuild
the private key and open the full cipher.

DES and AES are strong, but in full mode their session keys are sealed inside a
256-bit RSA block. RSA's security is only the difficulty of factoring the
modulus n, and 256 bits (~77 decimal digits) is far below the ~2048-bit minimum
for real security - it is factorable.

For the live demo we factor with yafu (Yet Another Factoring Utility), a fast
native tool whose SIQS/NFS sieve cracks a 256-bit modulus in well under a minute
on a laptop. yafu is a separate binary (see README for where to put it). If it
is missing we fall back to pure-Python primefac, but only for small moduli
(<= 160 bits) where that is still quick; a real 256-bit key then needs yafu.

The MITM always calls this from a BACKGROUND thread, never on the GUI thread.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# yafu prints each recovered factor as "P77 = <digits>" (P = proven prime,
# PRP = probable prime) after a "***factors found***" banner.
_FACTOR_LINE = re.compile(r"^(?:P|PRP)\d+\s*=\s*(\d+)\s*$", re.MULTILINE)

# Below this size pure-Python primefac is still fast, so we allow it as a
# fallback when yafu is not installed. A 256-bit key is far above this.
_PRIMEFAC_MAX_BITS = 160


def _find_yafu() -> str | None:
    """Locate the yafu binary: YAFU_PATH, then tools/, then PATH. None if absent.

    The release builds are named per-CPU (yafu-windows-avx2.exe, ...) as well as
    the plain yafu-x64.exe / yafu, so tools/ is scanned for any yafu* binary and
    the drop-in file needs no renaming."""
    env = os.environ.get("YAFU_PATH")
    if env and Path(env).is_file():
        return env
    # tools/ next to the source, and - when frozen by PyInstaller - the bundle's
    # own tools/ (sys._MEIPASS) where the .spec ships the binary.
    tools_dirs = [Path(__file__).resolve().parent / "tools"]
    if getattr(sys, "frozen", False):
        tools_dirs.append(Path(getattr(sys, "_MEIPASS", "")) / "tools")
    for tools in tools_dirs:
        if not tools.is_dir():
            continue
        # any yafu* executable the user dropped in, newest first
        cands = [p for p in tools.glob("yafu*")
                 if p.is_file() and p.suffix.lower() in ("", ".exe")]
        if cands:
            return str(max(cands, key=lambda p: p.stat().st_mtime))
    for name in ("yafu-x64", "yafu-windows-avx512ifma", "yafu-windows-avx512",
                 "yafu-windows-avx2", "yafu-windows-generic", "yafu"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _parse_factors(stdout: str) -> list[int]:
    """Pull the prime factors out of yafu's stdout (the P## = <digits> lines)."""
    return sorted(int(m) for m in _FACTOR_LINE.findall(stdout))


def _run_yafu(yafu: str, n: int, timeout: int) -> subprocess.CompletedProcess:
    """Run `yafu factor(n)` multi-threaded in a temp dir and return the result."""
    threads = min(os.cpu_count() or 1, 8)
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0  # no console popup
    with tempfile.TemporaryDirectory() as scratch:  # keep yafu.log / siqs.dat out of the repo
        try:
            return subprocess.run(
                [yafu, f"factor({n})", "-threads", str(threads)],
                cwd=scratch,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=flags,
            )
        except subprocess.TimeoutExpired as exc:
            # subprocess.run already killed the child; report it clearly.
            raise TimeoutError(
                f"yafu did not finish factoring in {timeout}s - raise the timeout "
                f"or use a smaller key for the demo"
            ) from exc


def _factor_with_yafu(yafu: str, n: int, timeout: int) -> tuple[int, int]:
    proc = _run_yafu(yafu, n, timeout)
    factors = _parse_factors(proc.stdout or "")
    if proc.returncode != 0 or not factors:
        # A crash (wrong CPU build, missing runtime) prints nothing we can parse;
        # surface the real reason instead of a confusing "did not factor" error.
        tail = (proc.stderr or "").strip().splitlines()[-1:] or ["(no error output)"]
        raise RuntimeError(
            f"yafu did not return factors (exit {proc.returncode}): {tail[0]}. "
            f"If this is an 'illegal instruction' crash, use the yafu-windows-avx2 build."
        )
    _validate(n, factors)
    return factors[0], factors[1]


def _factor_with_primefac(n: int) -> tuple[int, int]:
    import primefac  # lazy: only the fallback needs it

    factors = sorted(int(f) for f in primefac.primefac(n))
    _validate(n, factors)
    return factors[0], factors[1]


def _validate(n: int, factors: list[int]) -> None:
    if len(factors) != 2 or factors[0] * factors[1] != n:
        raise ValueError(f"RSA modulus did not factor into two primes (got {factors})")


def factor_semiprime(n: int, timeout: int = 120) -> tuple[int, int]:
    """Factor an RSA modulus (a product of two primes) into (p, q).

    Uses yafu if it is installed; otherwise falls back to pure-Python primefac
    for small moduli only. Raises ValueError if n does not split into exactly
    two prime factors, FileNotFoundError if a large key needs yafu but it is
    missing, or TimeoutError if yafu runs past `timeout` seconds."""
    n = int(n)
    yafu = _find_yafu()
    if yafu is not None:
        return _factor_with_yafu(yafu, n, timeout)
    if n.bit_length() <= _PRIMEFAC_MAX_BITS:
        return _factor_with_primefac(n)
    raise FileNotFoundError(
        f"yafu not found and this {n.bit_length()}-bit modulus is too large for the "
        f"pure-Python fallback. Install yafu: set the YAFU_PATH environment variable "
        f"to the binary, drop yafu-x64.exe in the project's tools/ folder, or put it "
        f"on your PATH. See the README (\"RSA factoring attack\")."
    )
