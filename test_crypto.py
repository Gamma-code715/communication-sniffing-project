"""
Project v2 - UNIT TESTS for the crypto engine and the audio tools.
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


class TestAudioTools(unittest.TestCase):
    def test_17_downsample_shrinks_audio_but_keeps_it_usable(self):
        tone = audio_io.make_tone(seconds=2.0, rate=44100)      # ~176 KB of 44.1 kHz PCM
        small = audio_io.downsample_wav(tone, 8000)
        info = audio_io.wav_info(small)
        self.assertEqual(info["rate"], 8000)
        self.assertAlmostEqual(info["seconds"], 2.0, places=1)  # same duration
        self.assertLess(len(small), len(tone) // 5)             # ~5.5x fewer bytes
        self.assertEqual(small[:4], b"RIFF")                    # standard WAV header kept
        self.assertEqual(audio_io.downsample_wav(small, 8000), small)   # no-op at/below target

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
        # Record & forge: the recorded WAV is resampled to mono 16 kHz float32, cleaned up
        # and handed to Whisper, and the recognised text is returned stripped. (Whisper
        # itself is stubbed; the real model needs a download and isn't unit-tested.)
        import numpy as np
        import stt
        got = {}

        class _FakeWhisper:                                 # OpenAI-Whisper shape: returns a dict
            def transcribe(self, audio, **kw):
                got["dtype"], got["size"] = audio.dtype, audio.size
                return {"text": "  hello world  "}

        stt._model, stt._backend = _FakeWhisper(), "openai"
        try:
            self.assertEqual(stt.transcribe(audio_io.make_tone(seconds=1.0, rate=44100)), "hello world")
            self.assertEqual(got["dtype"], np.float32)      # preprocessing keeps it float32 ...
            self.assertGreater(got["size"], 0)              # ... and non-empty
        finally:
            stt._model, stt._backend = None, None

    def test_20_stt_faster_whisper_backend_joins_segments(self):
        # When the faster-whisper backend is active, transcribe() joins the yielded
        # segments (its built-in VAD having dropped silence) into one stripped string.
        import stt

        class _Seg:
            def __init__(self, text):
                self.text = text

        class _FakeFaster:                                  # faster-whisper shape: (segments, info)
            def transcribe(self, audio, **kw):
                return iter([_Seg(" hello "), _Seg(" world ")]), object()

        stt._model, stt._backend = _FakeFaster(), "faster"
        try:
            self.assertEqual(stt.transcribe(audio_io.make_tone(seconds=1.0, rate=44100)), "hello world")
        finally:
            stt._model, stt._backend = None, None

    def test_21_stt_preprocess_cleans_up_a_noisy_take(self):
        # The noise front-end must (a) remove a DC / low-frequency offset and (b) bring a
        # quiet take up to a usable loudness - the two things that made 'base' misread.
        import numpy as np
        import stt
        rate = 16000
        t = np.arange(rate) / rate
        quiet = (0.02 * np.sin(2 * np.pi * 300 * t)).astype(np.float32)   # faint speech-band tone
        noisy = quiet + np.float32(0.1)                                   # + a DC/low-freq offset
        out = stt._preprocess(noisy, rate)
        self.assertEqual(out.dtype, np.float32)
        self.assertEqual(out.size, noisy.size)                           # length preserved
        self.assertLess(abs(float(out.mean())), 0.05)                    # DC offset removed
        self.assertLessEqual(float(np.max(np.abs(out))), 1.0 + 1e-6)     # never clips past full scale
        self.assertGreater(float(np.sqrt(np.mean(out * out))), 0.05)     # quiet take made audible

    def test_22_concat_wavs_joins_clips_to_one_mono_stream(self):
        # The MITM's rolling voice reference concatenates captured clips (any rate) into one
        # mono WAV so XTTS clones from a longer sample.
        a = audio_io.make_tone(seconds=1.0, rate=16000)
        b = audio_io.make_tone(seconds=2.0, rate=22050)
        joined = audio_io.concat_wavs([a, b], target_rate=16000)
        info = audio_io.wav_info(joined)
        self.assertEqual(info["rate"], 16000)
        self.assertEqual(info["channels"], 1)
        self.assertAlmostEqual(info["seconds"], 3.0, places=1)           # durations add up
        self.assertEqual(audio_io.wav_info(audio_io.concat_wavs([]))["frames"], 0)  # empty is safe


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
