"""
Project v2 - UNIT TESTS for the crypto engine, the autokey cipher and its break.
Run:  python -m unittest test_crypto -v
"""

import json
import tempfile
import unittest
from pathlib import Path

from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import analysis
import audio_io
import autokey
import crypto_layers as cl
import peer_core as pc


class TestLayers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sender = cl.generate_rsa_keypair()
        cls.receiver = cl.generate_rsa_keypair()
        cls.attacker = cl.generate_rsa_keypair()
        cls.audio = audio_io.make_tone(seconds=1.0)
        cls.meta = {"from": "Alice", "to": "Bob", "msg_id": "abc123", "timestamp": "2026-11-24T10:00:00"}

    # --- symmetric layers ----------------------------------------------------
    def test_01_des_roundtrip(self):
        key = get_random_bytes(cl.DES_KEY_SIZE)
        self.assertEqual(cl.des_decrypt(key, cl.des_encrypt(key, self.audio)), self.audio)

    def test_02_aes_roundtrip(self):
        key = get_random_bytes(cl.AES_KEY_SIZE)
        self.assertEqual(cl.aes_decrypt(key, cl.aes_encrypt(key, self.audio)), self.audio)

    def test_03_padding_non_block_sizes(self):
        key8, key16 = get_random_bytes(8), get_random_bytes(16)
        for n in (0, 1, 7, 8, 13, 16, 17):
            data = b"x" * n
            self.assertEqual(cl.des_decrypt(key8, cl.des_encrypt(key8, data)), data)
            self.assertEqual(cl.aes_decrypt(key16, cl.aes_encrypt(key16, data)), data)

    # --- RSA-256 key wrapping ------------------------------------------------
    def test_04_rsa256_key_is_256_bit(self):
        self.assertEqual(self.receiver.n.bit_length(), 256)

    def test_05_wrap_unwrap_two_blocks(self):
        des, aes = get_random_bytes(8), get_random_bytes(16)
        blob = cl.wrap_keys(self.receiver.publickey(), des, aes)
        self.assertEqual(len(blob), 2 * cl.RSA_BYTES)            # two 32-byte blocks
        self.assertEqual(cl.unwrap_keys(self.receiver, blob), (des, aes))

    def test_06_wrong_key_cannot_unwrap(self):
        blob = cl.wrap_keys(self.receiver.publickey(), get_random_bytes(8), get_random_bytes(16))
        with self.assertRaises(ValueError):
            cl.unwrap_keys(self.attacker, blob)

    # --- full pipeline + signature ------------------------------------------
    def test_07_full_pipeline(self):
        sealed = cl.seal(self.audio, self.meta, self.receiver.publickey(), self.sender)
        res = cl.open_sealed(sealed, self.receiver, self.sender.publickey())
        self.assertTrue(res.signature_ok)
        self.assertEqual(res.audio, self.audio)

    def test_08_tamper_breaks_signature(self):
        sealed = cl.seal(self.audio, self.meta, self.receiver.publickey(), self.sender)
        bad = bytearray(sealed.ciphertext)
        bad[len(bad) // 2] ^= 0x01
        sealed.ciphertext = bytes(bad)
        self.assertFalse(cl.open_sealed(sealed, self.receiver, self.sender.publickey()).signature_ok)

    def test_09_forged_signer_detected(self):
        forged = cl.seal(self.audio, self.meta, self.receiver.publickey(), self.attacker)
        self.assertFalse(cl.open_sealed(forged, self.receiver, self.sender.publickey()).signature_ok)

    def test_10_ciphertext_looks_random(self):
        sealed = cl.seal(self.audio, self.meta, self.receiver.publickey(), self.sender)
        self.assertGreater(analysis.shannon_entropy(sealed.ciphertext), 7.99)
        self.assertEqual(analysis.find_plaintext_markers(sealed.ciphertext), [])


class TestAutokey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audio = audio_io.make_tone(seconds=1.0)

    def test_11_roundtrip_keeps_length(self):
        ct = autokey.autokey_encrypt(b"SECRET", self.audio)
        self.assertEqual(len(ct), len(self.audio))
        self.assertEqual(autokey.autokey_decrypt(b"SECRET", ct), self.audio)

    def test_12_various_keyword_lengths(self):
        for kw in (b"a", b"keyword12", b"x" * 30):
            ct = autokey.autokey_encrypt(kw, self.audio)
            self.assertEqual(autokey.autokey_decrypt(kw, ct), self.audio)

    def test_13_wrong_keyword_is_not_wav(self):
        ct = autokey.autokey_encrypt(b"RIGHTKEY", self.audio)
        self.assertNotEqual(autokey.autokey_decrypt(b"WRONGKEY", ct)[:4], b"RIFF")

    def test_14_header_matches_module(self):
        self.assertEqual(autokey.wav_header(len(self.audio) - 44, 44100), self.audio[:44])

    def test_15_cryptanalysis_recovers_keyword_and_audio(self):
        ct = autokey.autokey_encrypt(b"topsecret", self.audio)
        result = autokey.break_autokey(ct)
        assert result is not None
        keyword, plaintext, m, rate = result
        self.assertEqual(keyword, b"topsecret")
        self.assertEqual(plaintext, self.audio)

    def test_16_cryptanalysis_fails_on_non_wav(self):
        ct = autokey.autokey_encrypt(b"key", b"this is not a wav file at all, just text bytes here!!")
        self.assertIsNone(autokey.break_autokey(ct))

    def test_17_downsample_shrinks_audio_but_keeps_it_usable(self):
        tone = audio_io.make_tone(seconds=2.0, rate=44100)      # ~176 KB of 44.1 kHz PCM
        small = audio_io.downsample_wav(tone, 8000)
        info = audio_io.wav_info(small)
        self.assertEqual(info["rate"], 8000)
        self.assertAlmostEqual(info["seconds"], 2.0, places=1)  # same duration
        self.assertLess(len(small), len(tone) // 5)             # ~5.5x fewer bytes
        self.assertEqual(small[:4], b"RIFF")                    # standard WAV header kept
        self.assertEqual(audio_io.downsample_wav(small, 8000), small)   # no-op at/below target
        # the autokey known-plaintext attack still applies to the smaller WAV
        result = autokey.break_autokey(autokey.autokey_encrypt(b"pw", small))
        self.assertIsNotNone(result)
        self.assertEqual(result[3], 8000)                       # recovered at the 8 kHz rate

    def test_18_bleep_sections_edits_audio_in_place(self):
        tone = audio_io.make_tone(seconds=3.0, rate=8000)
        bleeped = audio_io.bleep_sections(tone, n_sections=3)
        self.assertEqual(audio_io.wav_info(bleeped)["rate"], 8000)
        self.assertEqual(len(bleeped), len(tone))               # same length (sections replaced in place)
        self.assertNotEqual(bleeped, tone)                      # something changed
        a, _ = audio_io.wav_to_array(bleeped)
        b, _ = audio_io.wav_to_array(tone)
        self.assertTrue((a == b).any())                         # only SECTIONS changed, not the whole clip

    def test_19_stt_resamples_to_16k_float_and_returns_text(self):
        # Record & forge: the recorded WAV is resampled to mono 16 kHz float32 for Whisper,
        # and the recognised text is returned stripped. (Whisper itself is stubbed; the real
        # model needs a download and isn't unit-tested.)
        import numpy as np
        import stt
        got = {}

        class _FakeWhisper:
            def transcribe(self, audio, **kw):
                got["dtype"], got["size"] = audio.dtype, audio.size
                return {"text": "  hello world  "}

        stt._model = _FakeWhisper()
        try:
            self.assertEqual(stt.transcribe(audio_io.make_tone(seconds=1.0, rate=44100)), "hello world")
            self.assertEqual(got["dtype"], np.float32)
            self.assertGreater(got["size"], 0)
        finally:
            stt._model = None


class TestStaleV1Data(unittest.TestCase):
    """v1 (RSA-2048) and v2 (RSA-256) share ~/.cs401_voice. A leftover 2048-bit
    key or pin must be rebuilt/dropped, or v2 crashes ('int too big to convert'
    and 'key blob is not two RSA-256 blocks')."""

    def test_17_wrong_size_identity_is_regenerated(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "private_key.pem"
            path.write_bytes(RSA.generate(2048).export_key())        # a v1-style key on disk
            key = cl.load_or_create_identity(path)
            self.assertEqual(key.n.bit_length(), cl.RSA_BITS)         # returned key is fixed
            self.assertEqual(RSA.import_key(path.read_bytes()).n.bit_length(),
                             cl.RSA_BITS)                             # and the file was overwritten

    def test_18_stale_pins_dropped_good_pins_kept(self):
        def entry(k):
            return {"pem": k.publickey().export_key().decode(), "fingerprint": cl.fingerprint(k),
                    "ip": "127.0.0.1", "port": 5001}
        with tempfile.TemporaryDirectory() as d:
            peer_dir = Path(d) / "Alice"
            peer_dir.mkdir()
            (peer_dir / "contacts.json").write_text(json.dumps(
                {"Bob": entry(cl.generate_rsa_keypair()),            # valid 256-bit pin
                 "OldCarol": entry(RSA.generate(2048))}))            # v1 leftover pin
            node = pc.PeerNode("Alice", data_root=d, log=lambda *a, **k: None)
            self.assertIn("Bob", node.contacts)
            self.assertNotIn("OldCarol", node.contacts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
