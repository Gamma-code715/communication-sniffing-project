"""
crypto_layers.py (project v2) - the three-layer cryptographic engine.

    Layer 1  DES-CBC  (56-bit key)    encrypts the raw voice recording (WAV bytes)
    Layer 2  AES-CBC  (128-bit key)   encrypts the DES output a second time
    Layer 3  RSA-256  (PKCS#1 v1.5)   encrypts ONLY the two session keys, each in
                                      its own RSA block, so only the receiver can
                                      unwrap them

RSA is used here for one job only: carrying the DES and AES keys. A 256-bit RSA
modulus is deliberately weak (it can be factored), which keeps it in the same
"breakable on purpose" spirit as single-DES - good material for the report's
cryptanalysis section. Because a 256-bit modulus is tiny:

  * It holds about 21 bytes per PKCS#1 v1.5 block, so the 8-byte DES key and the
    16-byte AES key are wrapped in TWO separate blocks (64 bytes total), not one.
  * No standard signature scheme (PSS or PKCS#1 v1.5 over SHA-256) fits, so the
    integrity signature is a raw RSA signature over a truncated (64-bit) digest.
    This is academic-grade only; it is explained in the README's limitations.

Integrity + authenticity (kept from v1, adapted to RSA-256): the sender signs
the whole envelope with its private key, so a message the MITM changes or builds
itself fails verification - UNLESS the sender used the weak autokey-only mode,
which carries no signature at all (see autokey.py).

Receiver order is the reverse: verify signature -> RSA -> AES -> DES.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from Crypto.Cipher import AES, DES, PKCS1_v1_5
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Util.number import getPrime, inverse, GCD
from Crypto.Util.Padding import pad, unpad

DES_KEY_SIZE = 8      # 64 bits on the wire, 56 effective (8 parity bits)
AES_KEY_SIZE = 16     # AES-128
RSA_BITS = 256        # deliberately weak, and only ever used to carry the keys
RSA_BYTES = RSA_BITS // 8
SIG_DIGEST_BYTES = 8  # how much of the SHA-256 digest the tiny RSA key can sign

# Keys live in one fixed folder: same identity whatever folder the app is
# started from, and private keys stay out of the OneDrive-synced project folder.
DATA_HOME = Path.home() / ".cs401_voice"

# Envelope fields covered by the signature (routing fields like to_ip are not).
SIGNED_FIELDS = ("from", "to", "msg_id", "timestamp")


def _nolog(*_args, **_kwargs):
    pass


# ---------------------------------------------------------------------------
# Layer 1: DES
# ---------------------------------------------------------------------------
def des_encrypt(key: bytes, data: bytes) -> bytes:
    iv = get_random_bytes(DES.block_size)   # own IV, sent in front of the ciphertext
    return iv + bytes(DES.new(key, DES.MODE_CBC, iv).encrypt(pad(data, DES.block_size)))


def des_decrypt(key: bytes, blob: bytes) -> bytes:
    iv, ct = blob[:DES.block_size], blob[DES.block_size:]
    return unpad(DES.new(key, DES.MODE_CBC, iv).decrypt(ct), DES.block_size)


# ---------------------------------------------------------------------------
# Layer 2: AES
# ---------------------------------------------------------------------------
def aes_encrypt(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC)
    return cipher.iv + cipher.encrypt(pad(data, AES.block_size))


def aes_decrypt(key: bytes, blob: bytes) -> bytes:
    iv, ct = blob[:AES.block_size], blob[AES.block_size:]
    return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), AES.block_size)


# ---------------------------------------------------------------------------
# Layer 3: RSA-256 (key wrapping + a tiny raw signature)
# ---------------------------------------------------------------------------
def generate_rsa_keypair(bits: int = RSA_BITS):
    """Builds a weak RSA key by hand: pycryptodome refuses to generate anything
    under 1024 bits, so we pick two primes ourselves and construct the key."""
    e = 65537
    while True:
        p = getPrime(bits // 2)
        q = getPrime(bits - bits // 2)
        n = p * q
        if p == q or n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if GCD(e, phi) == 1:
            return RSA.construct((n, e, inverse(e, phi), p, q))


def rsa_encrypt(public_key, data: bytes) -> bytes:
    """Wrap one small secret (<= 21 bytes) in a single RSA-256 PKCS#1 v1.5 block."""
    return PKCS1_v1_5.new(public_key).encrypt(data)


def rsa_decrypt(private_key, data: bytes) -> bytes:
    out = PKCS1_v1_5.new(private_key).decrypt(data, None)
    if out is None:
        raise ValueError("RSA unwrap failed (wrong key or corrupt block)")
    return out


def wrap_keys(public_key, des_key: bytes, aes_key: bytes) -> bytes:
    """The DES key and the AES key, each in its own RSA-256 block."""
    return rsa_encrypt(public_key, des_key) + rsa_encrypt(public_key, aes_key)


def unwrap_keys(private_key, blob: bytes):
    if len(blob) != 2 * RSA_BYTES:
        raise ValueError("key blob is not two RSA-256 blocks")
    des_key = rsa_decrypt(private_key, blob[:RSA_BYTES])
    aes_key = rsa_decrypt(private_key, blob[RSA_BYTES:])
    if len(des_key) != DES_KEY_SIZE or len(aes_key) != AES_KEY_SIZE:
        raise ValueError("unwrapped keys have the wrong length")
    return des_key, aes_key


def _digest_int(digest) -> int:
    return int.from_bytes(digest.digest()[:SIG_DIGEST_BYTES], "big")


def rsa_sign(private_key, digest) -> bytes:
    """Raw RSA over the first 64 bits of the digest - the only thing a 256-bit
    key can sign. Academic strength only; it still binds the content to the key."""
    s = pow(_digest_int(digest), private_key.d, private_key.n)
    return s.to_bytes(RSA_BYTES, "big")


def rsa_verify(public_key, digest, signature: bytes) -> bool:
    try:
        s = int.from_bytes(signature, "big")
        return pow(s, public_key.e, public_key.n) == _digest_int(digest)
    except (ValueError, TypeError):
        return False


def fingerprint(key) -> str:
    """Short human-comparable fingerprint of a public key (SHA-256 of DER)."""
    der = key.publickey().export_key(format="DER")
    hx = SHA256.new(der).hexdigest().upper()[:24]
    return ":".join(hx[i:i + 4] for i in range(0, 24, 4))


def load_or_create_identity(path) -> RSA.RsaKey:
    """Loads this laptop's long-term RSA key pair, creating it on first run.

    If a stored key is the wrong size (e.g. a 2048-bit key left in the shared
    ~/.cs401_voice folder by project v1), it is regenerated: v2 is RSA-256, and
    signing a 2048-bit key into RSA_BYTES would raise "int too big to convert"."""
    path = Path(path)
    if path.exists():
        key = RSA.import_key(path.read_bytes())
        if key.n.bit_length() == RSA_BITS:
            return key
    key = generate_rsa_keypair()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(key.export_key())
    return key


# ---------------------------------------------------------------------------
# Envelope = signed metadata + RSA-wrapped keys + AES(DES(audio))
# ---------------------------------------------------------------------------
def envelope_digest(meta: dict, enc_keys: bytes, ciphertext: bytes):
    h = SHA256.new()
    signed = {k: meta.get(k) for k in SIGNED_FIELDS}
    h.update(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode())
    for part in (enc_keys, ciphertext):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h


@dataclass
class SealedMessage:
    meta: dict
    enc_keys: bytes      # RSA-256 PKCS#1 v1.5: des_key and aes_key, each in its own block
    ciphertext: bytes    # AES(DES(audio))
    signature: bytes     # raw RSA-256(sender_priv, first 64 bits of SHA-256(envelope))
    stats: dict = field(default_factory=dict)
    digest_hex: str = ""  # the SHA-256 the sender signed


@dataclass
class OpenResult:
    signature_ok: bool
    audio: bytes | None
    error: str | None
    digest_hex: str
    stats: dict = field(default_factory=dict)


def _ms(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000


def seal(audio: bytes, meta: dict, receiver_public_key, sender_private_key,
         log=_nolog) -> SealedMessage:
    """Sender side: DES -> AES -> RSA key wrap -> RSA signature."""
    stats: dict[str, float] = {"plaintext_bytes": len(audio)}

    des_key = get_random_bytes(DES_KEY_SIZE)
    aes_key = get_random_bytes(AES_KEY_SIZE)
    log(f"Fresh session keys  DES={des_key.hex()}  AES={aes_key.hex()}", "dim")

    t0 = time.perf_counter()
    layer1 = des_encrypt(des_key, audio)
    stats["des_ms"] = _ms(t0)
    log(f"Layer 1  DES-CBC : {len(audio):,} B audio -> {len(layer1):,} B "
        f"({stats['des_ms']:.0f} ms)", "step")

    t0 = time.perf_counter()
    layer2 = aes_encrypt(aes_key, layer1)
    stats["aes_ms"] = _ms(t0)
    log(f"Layer 2  AES-CBC : {len(layer1):,} B -> {len(layer2):,} B "
        f"({stats['aes_ms']:.0f} ms)", "step")

    t0 = time.perf_counter()
    enc_keys = wrap_keys(receiver_public_key, des_key, aes_key)
    stats["rsa_ms"] = _ms(t0)
    log(f"Layer 3  RSA-256 : DES + AES keys -> two blocks, {len(enc_keys)} B, "
        f"wrapped with receiver key {fingerprint(receiver_public_key)}", "step")

    t0 = time.perf_counter()
    digest = envelope_digest(meta, enc_keys, layer2)
    signature = rsa_sign(sender_private_key, digest)
    stats["sign_ms"] = _ms(t0)
    log(f"Signed   RSA-256 : SHA-256 {digest.hexdigest()[:24]}... signed with "
        f"sender key {fingerprint(sender_private_key)}", "step")

    stats["ciphertext_bytes"] = len(layer2)
    return SealedMessage(dict(meta), enc_keys, layer2, signature, stats, digest.hexdigest())


def open_sealed(msg: SealedMessage, receiver_private_key, sender_public_key,
                log=_nolog) -> OpenResult:
    """Receiver side: verify signature, then RSA -> AES -> DES."""
    stats: dict[str, float] = {}
    digest = envelope_digest(msg.meta, msg.enc_keys, msg.ciphertext)

    if sender_public_key is None:
        sig_ok = False
        log("No pinned public key for this sender - cannot verify the signature.", "warn")
    else:
        t0 = time.perf_counter()
        sig_ok = rsa_verify(sender_public_key, digest, msg.signature)
        stats["verify_ms"] = _ms(t0)
        if sig_ok:
            log(f"Signature VALID   (SHA-256 {digest.hexdigest()[:24]}...)", "ok")
        else:
            log(f"Signature INVALID (SHA-256 {digest.hexdigest()[:24]}... does not "
                f"match what the sender signed)", "bad")

    audio, error = None, None
    try:
        t0 = time.perf_counter()
        des_key, aes_key = unwrap_keys(receiver_private_key, msg.enc_keys)
        stats["rsa_ms"] = _ms(t0)
        log("Layer 3  RSA-256 removed: recovered DES + AES session keys", "step")

        t0 = time.perf_counter()
        layer1 = aes_decrypt(aes_key, msg.ciphertext)
        stats["aes_ms"] = _ms(t0)
        log(f"Layer 2  AES-CBC removed ({stats['aes_ms']:.0f} ms)", "step")

        t0 = time.perf_counter()
        audio = des_decrypt(des_key, layer1)
        stats["des_ms"] = _ms(t0)
        log(f"Layer 1  DES-CBC removed -> {len(audio):,} B of audio "
            f"({stats['des_ms']:.0f} ms)", "step")
    except (ValueError, TypeError) as exc:
        error = str(exc) or exc.__class__.__name__
        log(f"Decryption failed: {error}", "bad")

    return OpenResult(sig_ok, audio, error, digest.hexdigest(), stats)
