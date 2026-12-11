"""Tests for the live-call path (UPGRADE_PLAN 3.2, Phase A): session-key crypto, the per-frame
CTR + MAC, the datagram transport, the jitter buffer, and the CallReceiver's verify/decrypt/rekey
logic. All device-free - synthetic PCM, no microphone or speaker, sockets only on loopback.
"""
import tempfile
import time
import unittest

import audio_io
import crypto_layers as cl
import factoring
import live_call as L
import mitm_core as mc
import net
from peer_core import PeerNode

QUIET = lambda *a, **k: None
PCM = (bytes(range(256)) * 4)[:audio_io.FRAME_BYTES]         # one deterministic 960-byte frame


def _peer(name, tmp):
    return PeerNode(name, 0, data_root=tmp, log=QUIET)


def _audio_dg(des, aes, mac, epoch, seq, pcm=PCM):
    return L.pack_voice(L.TYPE_AUDIO, epoch, seq, cl.encrypt_frame(des, aes, mac, epoch, seq, pcm))


class TestSessionCrypto(unittest.TestCase):
    def setUp(self):
        self.rx = cl.generate_rsa_keypair()
        self.tx = cl.generate_rsa_keypair()

    def test_1_rekey_round_trip(self):
        des, aes = cl.new_session_keys()
        wrapped, sig = cl.seal_rekey(self.rx.publickey(), self.tx, des, aes, 5)
        d2, a2, mac = cl.open_rekey(self.rx, self.tx.publickey(), wrapped, sig, 5)
        self.assertEqual((d2, a2), (des, aes))
        self.assertEqual(mac, cl.derive_mac_key(des, aes))

    def test_2_rekey_bad_signature_rejected(self):
        des, aes = cl.new_session_keys()
        wrapped, sig = cl.seal_rekey(self.rx.publickey(), self.tx, des, aes, 1)
        other = cl.generate_rsa_keypair().publickey()
        self.assertRaises(ValueError, cl.open_rekey, self.rx, other, wrapped, sig, 1)
        # a changed epoch also breaks the signature (it is signed over epoch||wrapped)
        self.assertRaises(ValueError, cl.open_rekey, self.rx, self.tx.publickey(), wrapped, sig, 2)

    def test_3_frame_round_trip_and_independence(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        f10 = cl.encrypt_frame(des, aes, mac, 1, 10, PCM)
        f11 = cl.encrypt_frame(des, aes, mac, 1, 11, PCM)
        # frame 11 decrypts with no sight of frame 10 (CTR = loss-tolerant)
        self.assertEqual(cl.decrypt_frame(des, aes, mac, 1, 11, f11), PCM)
        self.assertEqual(cl.decrypt_frame(des, aes, mac, 1, 10, f10), PCM)
        self.assertNotEqual(f10[8:-16], PCM)                 # body is actually encrypted

    def test_4_tamper_and_wrong_context_rejected(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        f = cl.encrypt_frame(des, aes, mac, 1, 7, PCM)
        self.assertRaises(ValueError, cl.decrypt_frame, des, aes, mac, 1, 8, f)     # wrong seq
        self.assertRaises(ValueError, cl.decrypt_frame, des, aes, mac, 2, 7, f)     # wrong epoch
        bad = bytearray(f); bad[12] ^= 1
        self.assertRaises(ValueError, cl.decrypt_frame, des, aes, mac, 1, 7, bytes(bad))  # tampered


class TestTransport(unittest.TestCase):
    def test_5_pack_parse_round_trip(self):
        dg = L.pack_voice(L.TYPE_AUDIO, 3, 99, b"body-bytes")
        self.assertEqual(L.parse_voice(dg), (L.TYPE_AUDIO, 3, 99, b"body-bytes"))
        self.assertIsNone(L.parse_voice(b"not-ours"))

    def test_6_datagram_loopback_delivery(self):
        got = []
        lis = net.DatagramListener(port=0, on_datagram=lambda p, a: got.append(p))
        lis.start()
        t = time.time()
        while lis.port == 0 and time.time() - t < 2:
            time.sleep(0.01)
        net.send_datagram(b"frame-xyz", port=lis.port, unicast=["127.0.0.1"])
        t = time.time()
        while not got and time.time() - t < 2:
            time.sleep(0.01)
        lis.stop()
        self.assertEqual(got[:1], [b"frame-xyz"])


class TestJitterBuffer(unittest.TestCase):
    def _frame(self, n):
        return bytes([(n + 1) & 0xff]) * audio_io.FRAME_BYTES    # non-zero so it != silence

    def test_7_plays_in_order_gap_is_silence(self):
        jp = audio_io.JitterPlayer()
        for s in (0, 1, 3, 4):                                   # seq 2 is lost
            jp.push(s, self._frame(s))
        out = [jp._next_block() for _ in range(5)]
        decoded = [b[0] - 1 if b != jp._silence else "sil" for b in out]
        self.assertEqual(decoded, [0, 1, "sil", 3, 4])
        self.assertEqual((jp.played, jp.lost), (4, 1))

    def test_8_late_frame_before_cursor_is_dropped(self):
        jp = audio_io.JitterPlayer()
        jp.push(5, self._frame(5))
        jp._next_block()                                         # plays 5, cursor -> 6
        jp.push(5, self._frame(5))                               # too late
        self.assertEqual(jp._buf, {})

    def test_9_loss_tolerance_20_percent(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        jp = audio_io.JitterPlayer()
        import random
        rnd = random.Random(42)
        delivered = 0
        for seq in range(100):
            frame = cl.encrypt_frame(des, aes, mac, 1, seq, self._frame(seq % 200))
            if rnd.random() < 0.20:
                continue                                         # dropped in transit
            jp.push(seq, cl.decrypt_frame(des, aes, mac, 1, seq, frame))
            delivered += 1
        for _ in range(100):
            jp._next_block()
        self.assertEqual(jp.played, delivered)                   # every delivered frame decoded + played
        self.assertEqual(jp.played + jp.lost, 100)               # gaps counted, call never stalled


class TestCallReceiver(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.alice = _peer("Alice", self.tmp)
        self.bob = _peer("Bob", self.tmp)
        self.mal = _peer("Mallory", self.tmp)
        self.bob.pin_contact("Alice", self.alice.public_key.export_key(), "127.0.0.1", 5001)
        self.rx = L.CallReceiver(self.bob, autoplay=False)

    def _rekey_dg(self, epoch, des, aes, signer=None, name="Alice"):
        signer = signer or self.alice
        w, s = cl.seal_rekey(self.bob.public_key, signer.private_key, des, aes, epoch)
        return L.pack_voice(L.TYPE_REKEY, epoch, 0, L.pack_rekey_body(w, s, name))

    def test_10_verified_call_decodes(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        self.rx._on_datagram(self._rekey_dg(1, des, aes), ("x", 1))
        for seq in range(5):
            self.rx._on_datagram(_audio_dg(des, aes, mac, 1, seq), ("x", 1))
        self.assertEqual(self.rx.sender_name, "Alice")
        self.assertEqual(self.rx.epoch, 1)
        self.assertTrue(all(self.rx.player._next_block() == PCM for _ in range(5)))
        self.assertEqual(self.rx.bad, 0)

    def test_11_audio_before_rekey_waits(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        self.rx._on_datagram(_audio_dg(des, aes, mac, 1, 0), ("x", 1))   # keys not yet received
        self.assertEqual(self.rx.waiting, 1)
        self.assertFalse(self.rx.active)

    def test_12_unpinned_and_forged_rekeys_rejected(self):
        des, aes = cl.new_session_keys()
        self.rx._on_datagram(self._rekey_dg(1, des, aes, signer=self.mal, name="Mallory"), ("x", 1))
        self.assertNotIn(1, self.rx._keys)                       # unpinned sender
        self.rx._on_datagram(self._rekey_dg(2, des, aes, signer=self.mal, name="Alice"), ("x", 1))
        self.assertNotIn(2, self.rx._keys)                       # claims Alice, signed by Mallory

    def test_13_rekey_rolls_epoch_keeps_two(self):
        d1, a1 = cl.new_session_keys(); m1 = cl.derive_mac_key(d1, a1)
        d2, a2 = cl.new_session_keys(); m2 = cl.derive_mac_key(d2, a2)
        d3, a3 = cl.new_session_keys(); m3 = cl.derive_mac_key(d3, a3)
        for e, (d, a) in enumerate([(d1, a1), (d2, a2), (d3, a3)], start=1):
            self.rx._on_datagram(self._rekey_dg(e, d, a), ("x", 1))
        self.assertEqual(sorted(self.rx._keys), [2, 3])          # only the two newest epochs kept
        # a frame from the still-held epoch 2 decodes
        self.rx._on_datagram(_audio_dg(d2, a2, m2, 2, 0), ("x", 1))
        self.assertEqual(self.rx.player._next_block(), PCM)
        self.assertEqual(self.rx.bad, 0)

    def test_15_second_call_after_high_epochs_still_plays(self):
        # A first call climbs to epochs {2,3}; a NEW call resets the epoch to 1. Its keys must be
        # kept (prune by arrival order, not by epoch number) or the second call is dead air.
        for e in (1, 2, 3):
            d, a = cl.new_session_keys()
            self.rx._on_datagram(self._rekey_dg(e, d, a), ("x", 1))
        d, a = cl.new_session_keys(); m = cl.derive_mac_key(d, a)   # the second call, epoch 1 again
        self.rx._on_datagram(self._rekey_dg(1, d, a), ("x", 1))
        self.assertIn(1, self.rx._keys)                            # not pruned despite being "lower"
        self.rx._on_datagram(_audio_dg(d, a, m, 1, 500), ("x", 1))
        self.assertEqual(self.rx.waiting, 0)                       # decoded, not left waiting
        self.assertEqual(self.rx.epoch, 1)                         # banner tracks the current call
        self.assertIn(500, self.rx.player._buf)

    def test_24_rides_the_node_channel_via_demux(self):
        # The multi-device fix: start() hooks the node's own BroadcastListener (port 7000, the proven
        # channel), and a CS4L live-call datagram injected there is demultiplexed to the receiver - so
        # the call reaches it wherever messages do. (No separate port/socket.)
        self.rx.start()
        self.assertIsNotNone(self.bob.channel.on_datagram)         # hooked onto the node's channel
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        self.bob.channel.inject(self._rekey_dg(1, des, aes), ("x", 1))   # via BroadcastListener._take
        self.bob.channel.inject(_audio_dg(des, aes, mac, 1, 0), ("x", 1))
        self.assertEqual(self.rx.sender_name, "Alice")
        self.assertEqual(self.rx.bad, 0)
        self.assertEqual(self.rx.player._next_block(), PCM)         # demuxed + decrypted
        self.rx.stop()
        self.assertIsNone(self.bob.channel.on_datagram)             # unhooked on hang up

    def test_29_listen_encrypted_then_start_decryption(self):
        # Demo at the receiver: with decryption OFF it plays the RAW ciphertext (noise) and decodes
        # nothing; clicking "Start live decryption" (set_decrypt True) decodes normally.
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        self.rx._on_datagram(self._rekey_dg(1, des, aes), ("x", 1))   # keys arrive (receiver is legit)
        self.rx.set_decrypt(False)                                    # the "listen encrypted" option
        frame = _audio_dg(des, aes, mac, 1, 0)
        self.rx._on_datagram(frame, ("x", 1))
        self.assertEqual(self.rx.encrypted, 1)                        # a ciphertext frame was played
        self.assertEqual(self.rx.bad, 0)                              # nothing was decoded/failed
        ciphertext = L.parse_voice(frame)[3][8:-16]                   # raw bytes between nonce and MAC
        self.assertNotEqual(ciphertext, PCM)                          # really is ciphertext, not plaintext
        self.assertEqual(self.rx.player._next_block(), ciphertext)    # and that noise is what played
        self.rx.set_decrypt(True)                                     # the "Start live decryption" button
        self.rx._on_datagram(_audio_dg(des, aes, mac, 1, 1), ("x", 1))
        self.assertEqual(self.rx.player._next_block(), PCM)           # now the decrypted audio plays
        self.assertEqual(self.rx.bad, 0)

    def test_32_second_call_resets_the_jitter_cursor(self):
        # Sender hangs up and calls again: epoch resets to 1, seq resets to 0. The jitter cursor must
        # re-anchor, or the 2nd call is decoded but never played (the reported restart symptom).
        d1, a1 = cl.new_session_keys(); m1 = cl.derive_mac_key(d1, a1)
        self.rx._on_datagram(self._rekey_dg(3, d1, a1), ("x", 1))        # first call at epoch 3
        for seq in (200, 201, 202):
            self.rx._on_datagram(_audio_dg(d1, a1, m1, 3, seq), ("x", 1))
        for _ in range(3):
            self.rx.player._next_block()                                 # advance the cursor past 202
        d2, a2 = cl.new_session_keys(); m2 = cl.derive_mac_key(d2, a2)    # the second call
        self.rx._on_datagram(self._rekey_dg(1, d2, a2), ("x", 1))        # epoch resets -> player.reset()
        self.rx._on_datagram(_audio_dg(d2, a2, m2, 1, 0), ("x", 1))
        self.assertEqual(self.rx.player._next_block(), PCM)              # the 2nd call actually plays


class TestLatency(unittest.TestCase):
    def test_14_one_frame_under_50ms(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        t0 = time.perf_counter()
        dg = _audio_dg(des, aes, mac, 1, 1)
        ftype, epoch, seq, body = L.parse_voice(dg)
        out = cl.decrypt_frame(des, aes, mac, epoch, seq, body)
        self.assertEqual(out, PCM)
        self.assertLess(time.perf_counter() - t0, 0.05)


class TestCallInterceptor(unittest.TestCase):
    """The MITM listens to a live call: capture rekeys, factor the RECEIVER's key, decrypt the stream.
    Factoring and the receiver-pubkey fetch are stubbed, like test_integration.test_16."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.alice = _peer("Alice", self.tmp)
        self.bob = _peer("Bob", self.tmp)
        self.chan = mc.MitmChannel(port=0, data_root=self.tmp, log=QUIET, broadcast_addr="127.0.0.1",
                                   receiver_ip="127.0.0.1", call_autoplay=False)   # no audio device in tests
        self.ci = self.chan.call
        self._orig = (factoring.factor_semiprime, net.request)
        factoring.factor_semiprime = lambda n: tuple(sorted(
            (int(self.bob.private_key.p), int(self.bob.private_key.q))))
        net.request = lambda ip, p, hdr, **k: ({"type": "pubkey"}, [self.bob.public_key.export_key()])

    def tearDown(self):
        factoring.factor_semiprime, net.request = self._orig

    def _rekey(self, epoch, des, aes):
        w, s = cl.seal_rekey(self.bob.public_key, self.alice.private_key, des, aes, epoch)
        return L.pack_voice(L.TYPE_REKEY, epoch, 0, L.pack_rekey_body(w, s, "Alice"))

    def test_16_locked_until_factored_then_decrypts_live(self):
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        self.ci._on_datagram(self._rekey(1, des, aes), ("x", 1))
        self.assertTrue(self.ci.live and not self.ci.broken)
        # before factoring: frames are seen but locked (cannot decrypt)
        self.ci._on_datagram(_audio_dg(des, aes, mac, 1, 0), ("x", 1))
        self.assertEqual((self.ci.seen, self.ci.decoded), (1, 0))
        # factor the receiver's key, then frames decrypt live
        self.assertEqual(self.ci.break_call(), "Alice")
        self.assertTrue(self.ci.broken)
        for seq in range(1, 4):
            self.ci._on_datagram(_audio_dg(des, aes, mac, 1, seq), ("x", 1))
        self.assertEqual(self.ci.decoded, 3)
        self.assertTrue(all(self.ci.player._next_block() != self.ci.player._silence for _ in range(3)))

    def test_17_new_epoch_after_break_is_unwrapped_automatically(self):
        d1, a1 = cl.new_session_keys()
        self.ci._on_datagram(self._rekey(1, d1, a1), ("x", 1))
        self.ci.break_call()
        d2, a2 = cl.new_session_keys(); m2 = cl.derive_mac_key(d2, a2)
        self.ci._on_datagram(self._rekey(2, d2, a2), ("x", 1))      # rolled after the break
        self.ci._on_datagram(_audio_dg(d2, a2, m2, 2, 0), ("x", 1))
        self.assertEqual(self.ci.decoded, 1)                        # unwrapped the new epoch on arrival

    def test_18_frame_for_uncaptured_epoch_stays_locked(self):
        d1, a1 = cl.new_session_keys()
        self.ci._on_datagram(self._rekey(1, d1, a1), ("x", 1))
        self.ci.break_call()
        d9, a9 = cl.new_session_keys(); m9 = cl.derive_mac_key(d9, a9)   # epoch 9 rekey never captured
        self.ci._on_datagram(_audio_dg(d9, a9, m9, 9, 0), ("x", 1))
        self.assertEqual(self.ci.decoded, 0)                        # no keys for epoch 9 -> not decoded

    def test_23_cipher_sample_is_ciphertext_while_locked(self):
        import analysis
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        self.ci._on_datagram(self._rekey(1, des, aes), ("x", 1))
        for seq in range(50):                                 # capture frames WITHOUT factoring
            self.ci._on_datagram(_audio_dg(des, aes, mac, 1, seq), ("x", 1))
        sample = self.ci.cipher_sample()
        self.assertGreater(len(sample), 10000)
        self.assertEqual(self.ci.decoded, 0)                  # still locked (not factored)
        self.assertGreater(analysis.shannon_entropy(sample), 7.9)      # looks random, not audio
        self.assertEqual(analysis.find_plaintext_markers(sample), [])  # no RIFF/WAVE markers

    def test_19_save_wav_writes_decrypted_audio(self):
        des, aes = cl.new_session_keys(); mac = cl.derive_mac_key(des, aes)
        self.ci._on_datagram(self._rekey(1, des, aes), ("x", 1))
        self.ci.break_call()
        for seq in range(5):
            self.ci._on_datagram(_audio_dg(des, aes, mac, 1, seq), ("x", 1))
        out = f"{self.tmp}/call.wav"
        self.assertEqual(self.ci.save_wav(out), 5)
        info = audio_io.wav_info(audio_io.load_wav_file(out))
        self.assertEqual(info["rate"], audio_io.CALL_RATE)
        self.assertAlmostEqual(info["seconds"], 5 * audio_io.FRAME_MS / 1000.0, places=2)

    def test_33_second_call_replays_after_restart(self):
        # The reported bug: after the sender hangs up and calls again, the MITM decrypts but plays
        # nothing, because the jitter cursor stayed at the old call's seq. A new call must re-anchor it.
        d1, a1 = cl.new_session_keys(); m1 = cl.derive_mac_key(d1, a1)
        self.ci._on_datagram(self._rekey(3, d1, a1), ("x", 1))
        self.ci.break_call()
        for seq in (300, 301):
            self.ci._on_datagram(_audio_dg(d1, a1, m1, 3, seq), ("x", 1))
        for _ in range(2):
            self.ci.player._next_block()                                 # advance past the first call
        d2, a2 = cl.new_session_keys(); m2 = cl.derive_mac_key(d2, a2)    # second call: epoch resets to 1
        self.ci._on_datagram(self._rekey(1, d2, a2), ("x", 1))
        self.ci._on_datagram(_audio_dg(d2, a2, m2, 1, 0), ("x", 1))
        self.assertEqual(self.ci.decoded, 3)                             # all three decrypted
        self.assertEqual(self.ci.player._next_block(), PCM)              # and the 2nd call actually plays

    def test_34_listening_banks_the_voice_and_saves_a_copy(self):
        # Just LISTENING to the call builds the sender's voice profile and writes a saved copy, so the
        # forge can clone the voice later even after the sender falls silent.
        des, aes = cl.new_session_keys(); mac = cl.derive_mac_key(des, aes)
        self.ci._on_datagram(self._rekey(1, des, aes), ("x", 1))
        self.ci.break_call()
        self.assertEqual(self.chan.reference_seconds("Alice"), 0.0)      # nothing banked yet
        for seq in range(70):                                           # > 2 s of audio -> at least one flush
            self.ci._on_datagram(_audio_dg(des, aes, mac, 1, seq), ("x", 1))
        self.assertGreater(self.chan.reference_seconds("Alice"), 1.5)    # voice profile built from listening
        self.assertIsNotNone(self.chan.reference_for("Alice"))
        self.assertTrue((self.chan.dir / "voice_Alice.wav").exists())    # a saved copy on disk


class TestCallForger(unittest.TestCase):
    """Active attack (B2): the MITM streams a forged call signed with the sender's factored key, and a
    receiver that has pinned the sender accepts it as genuine (VERIFIED)."""

    def test_20_forged_call_is_accepted_as_the_sender(self):
        tmp = tempfile.mkdtemp()
        alice = _peer("Alice", tmp)
        bob = _peer("Bob", tmp)
        bob.pin_contact("Alice", alice.public_key.export_key(), "127.0.0.1", 5001)
        # alice.private_key stands in for the key the MITM would FACTOR; forge a call as Alice to Bob.
        cf = mc.CallForger("Alice", alice.private_key, bob.public_key, log=QUIET)
        cf._sender.close()
        captured = []
        cf._sender = type("FakeSender", (), {"send": lambda _s, p, unicast=(): captured.append(p),
                                             "close": lambda _s: None})()
        cf._roll_epoch()                                      # one signed-as-Alice rekey
        cf.stream_clip(audio_io.make_tone(seconds=0.2, rate=16000))   # a few forged audio frames
        self.assertGreater(len(captured), 1)
        rx = L.CallReceiver(bob, autoplay=False)              # Bob has Alice pinned
        for payload in captured:
            rx._on_datagram(payload, ("x", 1))
        self.assertEqual(rx.sender_name, "Alice")            # accepted as genuine
        self.assertEqual(rx.bad, 0)
        self.assertGreater(len(rx.player._buf), 0)           # forged frames decoded + buffered


class TestRevoiceDriver(unittest.TestCase):
    """The re-voice segment: decrypted audio -> STT -> clone -> stream. STT/clone stubbed (no models)."""

    def test_21_revoice_segment_transcribes_clones_and_streams(self):
        import stt
        import voice_mimic
        tmp = tempfile.mkdtemp()
        chan = mc.MitmChannel(port=0, data_root=tmp, log=QUIET, broadcast_addr="127.0.0.1",
                              receiver_ip="127.0.0.1", call_autoplay=False)
        clips = []
        chan._forger = type("FakeForger", (), {"sender_name": "Alice",
                                               "stream_clip": lambda _s, wav: clips.append(wav)})()
        o1, o2 = stt.transcribe, voice_mimic.mimic
        stt.transcribe = lambda wav: "hello bob"
        voice_mimic.mimic = lambda text, reference_wav=None, **k: audio_io.make_tone(seconds=0.1, rate=16000)
        try:
            chan._revoice_segment(bytes(audio_io.FRAME_BYTES * 10))   # a chunk of "decrypted" audio
        finally:
            stt.transcribe, voice_mimic.mimic = o1, o2
        self.assertEqual(len(clips), 1)                       # transcribed -> cloned -> streamed once

    def test_22_revoice_loop_segments_drained_audio(self):
        import threading
        tmp = tempfile.mkdtemp()
        chan = mc.MitmChannel(port=0, data_root=tmp, log=QUIET, broadcast_addr="127.0.0.1",
                              receiver_ip="127.0.0.1", call_autoplay=False)
        segments = []
        chan._forger = type("FakeForger", (), {"sender_name": "Alice"})()
        chan._forge_stop = threading.Event()
        # exactly one 4 s segment of decrypted audio, then nothing
        big = bytes(int(4.0 * audio_io.CALL_RATE) * 2)
        drained = {"done": False}

        def fake_drain():
            if drained["done"]:
                return b""
            drained["done"] = True
            return big

        chan.call.drain_pcm = fake_drain
        chan._revoice_segment = lambda seg: (segments.append(seg), chan._forge_stop.set())[0]
        chan._revoice_loop()                                  # runs until the stop event is set
        self.assertEqual(len(segments), 1)                    # the drained audio became one ~4 s segment
        self.assertEqual(len(segments[0]), int(4.0 * audio_io.CALL_RATE) * 2)

    def test_25_revoice_prefers_freevc_when_a_reference_exists(self):
        # With a voice reference captured, the re-voice path uses direct voice conversion (FreeVC,
        # audio->audio) and does NOT transcribe. Falls back to STT+clone only when VC is unavailable.
        import stt
        import voice_mimic
        tmp = tempfile.mkdtemp()
        chan = mc.MitmChannel(port=0, data_root=tmp, log=QUIET, broadcast_addr="127.0.0.1",
                              receiver_ip="127.0.0.1", call_autoplay=False)
        chan.add_voice_reference("Alice", audio_io.make_tone(seconds=1.0, rate=16000))   # a profile
        clips, got = [], {}
        chan._forger = type("FF", (), {"sender_name": "Alice",
                                       "stream_clip": lambda _s, w: clips.append(w)})()
        ofa, oconv, ostt = voice_mimic.freevc_available, voice_mimic.convert, stt.transcribe
        voice_mimic.freevc_available = lambda: True
        voice_mimic.convert = lambda src, ref, **k: (got.update(src=src, ref=ref),
                                                     audio_io.make_tone(seconds=0.1, rate=16000))[1]
        def _no_stt(wav):
            raise AssertionError("STT must not run when FreeVC converts directly")
        stt.transcribe = _no_stt
        try:
            chan._revoice_segment(bytes(audio_io.FRAME_BYTES * 10))
        finally:
            voice_mimic.freevc_available, voice_mimic.convert, stt.transcribe = ofa, oconv, ostt
        self.assertEqual(len(clips), 1)                   # converted + streamed, no STT
        self.assertIn("ref", got)                         # used the voice profile as the target voice

    def test_35_speak_as_sender_clones_typed_text_into_the_call(self):
        # The MITM speaks a typed sentence in the sender's CAPTURED voice, streamed into the forged
        # call - so it can put words in the sender's mouth even while the real sender is silent.
        import voice_mimic
        tmp = tempfile.mkdtemp()
        chan = mc.MitmChannel(port=0, data_root=tmp, log=QUIET, broadcast_addr="127.0.0.1",
                              receiver_ip="127.0.0.1", call_autoplay=False)
        self.assertRaises(RuntimeError, chan.speak_as_sender, "hello")   # not forging -> refuses
        clips = []
        chan._forger = type("FF", (), {"sender_name": "Alice",
                                       "stream_clip": lambda _s, w: clips.append(w)})()
        self.assertRaises(RuntimeError, chan.speak_as_sender, "hello")   # forging but no banked voice
        chan.add_voice_reference("Alice", audio_io.make_tone(seconds=1.0, rate=16000))   # banked voice
        om = voice_mimic.mimic
        voice_mimic.mimic = lambda text, reference_wav=None, **k: audio_io.make_tone(seconds=0.1, rate=16000)
        try:
            chan.speak_as_sender("say this even while they are silent")
        finally:
            voice_mimic.mimic = om
        self.assertEqual(len(clips), 1)                   # typed text -> cloned in the voice -> streamed


class TestDeviceSelection(unittest.TestCase):
    """voice_mimic runs the voice models on the GPU when a CUDA torch is present, on the CPU
    otherwise, and CS401_DEVICE overrides the choice. Device-free: only the selection logic is
    checked (no model is loaded)."""

    def test_27_cs401_device_override_wins(self):
        import os
        from unittest import mock
        import voice_mimic
        with mock.patch.dict(os.environ, {"CS401_DEVICE": "cpu"}):
            self.assertEqual(voice_mimic._pick_device(), "cpu")
        with mock.patch.dict(os.environ, {"CS401_DEVICE": "cuda"}):
            self.assertEqual(voice_mimic._pick_device(), "cuda")

    def test_28_auto_matches_torch_availability(self):
        import os
        from unittest import mock
        import voice_mimic
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CS401_DEVICE", None)          # restored on exit by patch.dict
            dev = voice_mimic._pick_device()
        self.assertIn(dev, ("cpu", "cuda"))
        try:
            import torch
            self.assertEqual(dev, "cuda" if torch.cuda.is_available() else "cpu")
        except Exception:
            self.assertEqual(dev, "cpu")                  # no torch -> CPU


if __name__ == "__main__":
    unittest.main()
