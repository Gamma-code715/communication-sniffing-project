"""
Project v2 - INTEGRATION TESTS over the real UDP broadcast channel (loopback).

Each test keeps a single listener bound at a time (Windows delivers a loopback
unicast datagram to only one socket), which matches how the separate laptops
behave on a real hotspot. Run:  python -m unittest test_integration -v
"""

import importlib.util
import os
import shutil
import socket
import tempfile
import time
import unittest

# keep the forgery test fast and offline: never load the 1.8 GB XTTS model here
os.environ["CS401_VOICE"] = "pyttsx3"

# scapy is an OPTIONAL dependency (MITM ARP-spoof only); arp_spoof imports it lazily so the apps run
# without it. The one test that builds scapy packets skips when it isn't installed, so a base install
# (requirements.txt, no scapy) still passes `python -m unittest`.
_HAS_SCAPY = importlib.util.find_spec("scapy") is not None

import audio_io
import mitm_core as mc
import peer_core as pc

quiet = lambda *a, **k: None  # noqa: E731
LOOPBACK = "127.0.0.1"


def free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_until(cond, timeout=4.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.03)
    return False


class TestBroadcastScenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.voice = audio_io.make_tone(seconds=2.0, freqs=(300.0, 450.0))
        cls.keyword = b"topsecret"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _peer(self, name, port, listen=False):
        node = pc.PeerNode(name, port=0, data_root=self.tmp, log=quiet,
                           channel_port=port, broadcast_addr=LOOPBACK)
        if listen:
            node.start()
        return node

    # --- full mode -----------------------------------------------------------
    def test_1_full_mode_delivery(self):
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        try:
            alice = self._peer("Alice", port)
            alice.exchange_keys(LOOPBACK, bob.port)
            alice.broadcast_voice_full("Bob", self.voice)
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.status, pc.STATUS_VERIFIED)
            self.assertEqual(msg.audio, self.voice)
        finally:
            bob.stop()

    def test_21_arp_captured_payload_injects_as_intercept(self):
        # The ARP-spoof sniffer feeds each captured UDP datagram into listener.inject();
        # it must reassemble and surface as an intercept exactly like a sniffed broadcast
        # chunk would. (The live poison/sniff needs npcap + hardware and isn't unit-tested.)
        import uuid
        import net
        port = free_udp_port()
        mitm = mc.MitmChannel(port=port, data_root=self.tmp, log=quiet, broadcast_addr="255.255.255.255")
        try:
            header = {"type": "voice", "mode": "full", "from": "Alice", "to": "Bob"}
            blob = net.frame_bytes(header, [b"keys", b"cipher", b"sig"])
            chunks = [blob[i:i + net.BC_CHUNK] for i in range(0, len(blob), net.BC_CHUNK)] or [b""]
            mid = uuid.uuid4().bytes
            for i, c in enumerate(chunks):                # as the ARP sniffer would deliver them
                mitm.listener.inject(net.pack_chunk(mid, len(chunks), i, c), ("10.210.19.28", port))
            self.assertTrue(mitm.intercepts)
            self.assertEqual(mitm.intercepts[-1].header["from"], "Alice")
            self.assertEqual(mitm.intercepts[-1].src, "10.210.19.28")   # real sender IP preserved
        finally:
            mitm.stop()

    def test_22_arp_sweep_fails_gracefully_without_npcap(self):
        # The ARP host-sweep needs npcap + admin; when it can't run, arp_sweep() must return
        # [] (so the GUI says "type the IP") instead of throwing. (The live sweep itself needs
        # real NICs and isn't unit-tested.)
        import arp_spoof
        mitm = mc.MitmChannel(port=free_udp_port(), data_root=self.tmp, log=quiet,
                              broadcast_addr="255.255.255.255")
        orig = arp_spoof.sweep_hosts
        arp_spoof.sweep_hosts = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no npcap"))
        try:
            self.assertEqual(mitm.arp_sweep(), [])
        finally:
            arp_spoof.sweep_hosts = orig
            mitm.stop()

    def test_23_arp_table_parse_picks_dynamic_hosts(self):
        # The host sweep reads live devices from `arp -a`: keep dynamic entries, drop static
        # (broadcast/multicast) and the MITM's own IP, de-dup, sort.
        import arp_spoof
        out = ("  Internet Address      Physical Address      Type\n"
               "  10.210.19.185         72-7e-f8-f3-3b-bb     dynamic\n"
               "  10.210.19.200         38-d5-7a-5e-60-83     dynamic\n"
               "  10.210.19.166         aa-bb-cc-dd-ee-ff     dynamic\n"   # my own -> excluded
               "  224.0.0.22            01-00-5e-00-00-16     static\n"
               "  255.255.255.255       ff-ff-ff-ff-ff-ff     static\n")
        self.assertEqual(arp_spoof._dynamic_entries(out, {"10.210.19.166"}),
                         [("10.210.19.185", "72-7e-f8-f3-3b-bb"),
                          ("10.210.19.200", "38-d5-7a-5e-60-83")])

    def test_25_mac_from_arp_table_reads_os_cache_not_broadcast(self):
        # On a hotspot that drops client-to-client broadcast, scapy's getmacbyip returns None
        # even though the OS ARP table already holds the MAC. The spoofer must read that table
        # and hand scapy a colon-lowercase MAC; absent IP -> None (so getmacbyip still runs).
        import arp_spoof
        out = ("  Internet Address      Physical Address      Type\n"
               "  10.210.19.68          38-d5-7a-5e-60-83     dynamic\n")
        self.assertEqual(arp_spoof._mac_from_arp_output("10.210.19.68", out), "38:d5:7a:5e:60:83")
        self.assertIsNone(arp_spoof._mac_from_arp_output("10.210.19.99", out))

    @unittest.skipUnless(_HAS_SCAPY, "scapy not installed (optional; MITM ARP-spoof only)")
    def test_26_arp_relay_jam_drops_voice_but_still_captures(self):
        # With ARP-spoof the receiver's only copy is the MITM's relay, so jamming = NOT forwarding
        # the victim's voice. While blocking: the voice frame must NOT be relayed (receiver gets
        # nothing) but MUST still be captured (the MITM reads it). Non-voice is always relayed so
        # the link stays up; with blocking off the voice is relayed normally.
        import queue
        import arp_spoof
        from scapy.all import Ether, IP, UDP, Raw
        blocking = {"on": False}
        sent, captured = [], queue.Queue()
        sp = arp_spoof.ArpSpoofer("10.0.0.5", "10.0.0.9", 7000, on_payload=None,
                                  is_blocking=lambda: blocking["on"])
        sp._my_mac, sp._sender_mac, sp._receiver_mac = "aa", "11", "22"
        sp._l2 = type("L2", (), {"send": lambda _s, p: sent.append(bytes(p))})()
        sp._iq = captured

        def mkvoice():
            p = (Ether(src="33", dst="aa") / IP(src="10.0.0.5", dst="10.0.0.9") /
                 UDP(sport=50000, dport=7000) / Raw(load=b"CS4V" + bytes(30)))
            return Ether(bytes(p))
        def mkother():
            p = (Ether(src="33", dst="aa") / IP(src="10.0.0.5", dst="10.0.0.9") /
                 UDP(sport=50000, dport=9999) / Raw(load=b"hello"))
            return Ether(bytes(p))

        sp._relay_one(mkvoice())                 # blocking off: relay + capture
        self.assertEqual(len(sent), 1)
        self.assertEqual(captured.qsize(), 1)
        blocking["on"] = True
        sp._relay_one(mkvoice())                 # blocking on: NO relay, but still captured
        self.assertEqual(len(sent), 1)           # unchanged -> voice dropped from the relay
        self.assertEqual(captured.qsize(), 2)    # still captured for the MITM
        sp._relay_one(mkother())                 # non-voice always relayed, even while blocking
        self.assertEqual(len(sent), 2)

    @unittest.skipUnless(_HAS_SCAPY, "scapy not installed (optional; MITM ARP-spoof only)")
    def test_30_arp_call_jam_drops_the_real_live_call(self):
        # Phase B2: live-call frames (CS4L) now ride the SAME voice port as messages, distinguished by
        # magic. With the CALL jam on, a CS4L frame is NOT relayed (so the receiver hears only the
        # MITM's forgery) but is still captured; a message (CS4V) frame is unaffected by the call jam.
        import queue
        import arp_spoof
        import net
        from scapy.all import Ether, IP, UDP, Raw
        blocking = {"on": False}
        sent = []
        sp = arp_spoof.ArpSpoofer("10.0.0.5", "10.0.0.9", net.BROADCAST_PORT, on_payload=None,
                                  call_is_blocking=lambda: blocking["on"])
        sp._my_mac, sp._sender_mac, sp._receiver_mac = "aa", "11", "22"
        sp._l2 = type("L2", (), {"send": lambda _s, p: sent.append(bytes(p))})()
        sp._iq = queue.Queue()

        def mk(magic):
            p = (Ether(src="33", dst="aa") / IP(src="10.0.0.5", dst="10.0.0.9") /
                 UDP(sport=50000, dport=net.BROADCAST_PORT) / Raw(load=magic + bytes(20)))
            return Ether(bytes(p))

        sp._relay_one(mk(b"CS4L"))               # jam off: relayed + captured
        self.assertEqual(len(sent), 1)
        self.assertEqual(sp._iq.qsize(), 1)
        blocking["on"] = True
        sp._relay_one(mk(b"CS4L"))               # call jam on: NOT relayed, but still captured
        self.assertEqual(len(sent), 1)           # unchanged -> real call dropped from the relay
        self.assertEqual(sp._iq.qsize(), 2)
        sp._relay_one(mk(b"CS4V"))               # a MESSAGE frame is NOT dropped by the CALL jam
        self.assertEqual(len(sent), 2)

    def test_24_sendto_retries_on_full_buffer_instead_of_dropping(self):
        # A long message (~700 chunks) overflows the UDP send buffer on slow Wi-Fi; the sender
        # must RETRY (backpressure), not swallow the OSError and drop the chunk - that silent
        # drop was why a 60 s message never arrived. Bounded, so a dead socket can't hang it.
        import net

        class Flaky:
            def __init__(self, fail_n):
                self.fail_n, self.calls, self.ok = fail_n, 0, False

            def sendto(self, pkt, addr):
                self.calls += 1
                if self.calls <= self.fail_n:
                    raise OSError(10055, "no buffer space")
                self.ok = True

        s = Flaky(5)
        net._sendto_retry(s, b"x", "127.0.0.1", 7000)
        self.assertTrue(s.ok)                 # delivered, not dropped
        self.assertEqual(s.calls, 6)          # retried past the 5 failures
        dead = Flaky(10 ** 9)
        net._sendto_retry(dead, b"x", "127.0.0.1", 7000, tries=4)
        self.assertFalse(dead.ok)             # bounded give-up, no hang
        self.assertEqual(dead.calls, 4)

    # --- the MITM cannot read full mode without breaking RSA ----------------
    def test_3_mitm_cannot_crack_full_mode(self):
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        bob.stop()                                                # free the port for the sniffer
        mitm = mc.MitmChannel(port=port, data_root=self.tmp, log=quiet, broadcast_addr=LOOPBACK)
        mitm.start()
        try:
            alice = self._peer("Alice", port)
            # a key exchange needs a live TCP server, so pin Bob's key directly
            alice.pin_contact("Bob", bob.public_key.export_key(), LOOPBACK, bob.port)
            alice.broadcast_voice_full("Bob", self.voice)
            self.assertTrue(wait_until(lambda: mitm.intercepts))
            icpt = mitm.intercepts[-1]
            self.assertEqual(icpt.mode, "full")
            self.assertIn("FAILED", mitm.try_rsa(icpt.index))
        finally:
            mitm.stop()

    # --- network discovery: the MITM scans for the receiver ------------------
    def test_7_mitm_discovers_receiver(self):
        import net
        bob = self._peer("Bob", free_udp_port(), listen=True)   # TCP key-exchange server is up
        orig = net.all_ipv4
        net.all_ipv4 = lambda: ["127.0.0.2"]                    # scan loopback only, deterministic
        try:
            mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                                  data_root=self.tmp)
            found = mitm.discover_receivers(port=bob.port, timeout=0.2)
            self.assertIn("Bob", {f["name"] for f in found})
            self.assertIn(bob.fingerprint, {f["fingerprint"] for f in found})
        finally:
            net.all_ipv4 = orig
            bob.stop()

    # --- block mode jams foreign messages, never the MITM's own -------------
    def test_9_block_mode_jams_only_foreign(self):
        import net
        calls = []
        orig = net.flood_garbage
        net.flood_garbage = lambda mid, n, **k: calls.append((mid, n))
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        try:
            mitm.set_block(True)
            foreign = b"\x11" * 16
            self.assertTrue(mitm._on_chunk(foreign, 4, 0, b"x", ("1.2.3.4", 7000)))   # dropped
            self.assertTrue(wait_until(lambda: calls, 1.0))
            self.assertEqual(calls[0], (foreign, 4))                                   # flooded garbage once
            self.assertTrue(mitm._on_chunk(foreign, 4, 1, b"y", ("1.2.3.4", 7000)))   # still dropped
            self.assertEqual(len(calls), 1)                                            # but not re-jammed
            # the MITM's own tagged garbage echo is dropped and never captured
            self.assertTrue(mitm._on_chunk(foreign, 4, 2, net.JAM_TAG + b"zzz", ("1.2.3.4", 7000)))
            self.assertEqual(len(mitm._capture[foreign]["chunks"]), 2)                 # only the 2 real chunks
            own = b"\x22" * 16
            mitm._own_mids.add(own)
            self.assertTrue(mitm._on_chunk(own, 4, 0, b"z", ("1.2.3.4", 7000)))        # own frame ignored
            self.assertNotIn(own, mitm._capture)                                        # never captured/jammed
        finally:
            net.flood_garbage = orig
            mitm.stop()

    # --- a jammed message is still captured by the MITM ---------------------
    def test_11_jammed_message_is_captured(self):
        import net
        orig = net.flood_garbage
        net.flood_garbage = lambda *a, **k: None                 # don't really flood in the test
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        try:
            mitm.set_block(True)
            header = {"type": "voice", "mode": "full", "from": "Alice",
                      "to": "Bob", "msg_id": "jam1"}
            blob = net.frame_bytes(header, [b"keys", self.voice, b"sig"])
            mid = b"\x33" * 16
            chunks = [blob[i:i + net.BC_CHUNK] for i in range(0, len(blob), net.BC_CHUNK)] or [b""]
            for i, c in enumerate(chunks):                        # deliver the real chunks
                mitm._on_chunk(mid, len(chunks), i, c, ("9.9.9.9", 7000))
            self.assertTrue(mitm.intercepts)                      # the MITM now sees it
            icpt = mitm.intercepts[-1]
            self.assertIn("BLOCKED", icpt.note)                   # captured while jamming the receiver
            self.assertEqual(icpt.mode, "full")
        finally:
            net.flood_garbage = orig
            mitm.stop()

    def test_10_own_mid_registered_before_broadcast(self):
        # The MITM must register its own message id BEFORE sending; a broadcast
        # echoes back to its listener at once, and with block on it would jam itself.
        import net
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        seen = {}
        orig = net.broadcast_frame

        def spy(header, parts=(), mid=None, **k):
            seen["registered_first"] = mid in mitm._own_mids
            return mid.hex(), 1, 0

        net.broadcast_frame = spy
        try:
            mitm._broadcast_own({"type": "voice"}, [b"x"])
            self.assertTrue(seen["registered_first"])
        finally:
            net.broadcast_frame = orig
            mitm.stop()

    # --- a bystander receiver must not call a valid message TAMPERED ----------
    def test_12_message_for_another_recipient_is_not_tampered(self):
        # The channel is broadcast, so a second receiver also hears a message
        # meant for someone else. With a valid signature it must read OTHER
        # RECIPIENT (ignored), not the alarming TAMPERED.
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        try:
            alice = self._peer("Alice", port)
            carol = self._peer("Carol", port)
            bob.pin_contact("Alice", alice.public_key.export_key(), LOOPBACK, 0)
            alice.pin_contact("Carol", carol.public_key.export_key(), LOOPBACK, 0)
            alice.broadcast_voice_full("Carol", self.voice)      # addressed to Carol, not Bob
            self.assertTrue(wait_until(lambda: bob.inbox))
            self.assertEqual(bob.inbox[-1].status, pc.STATUS_OTHER)
        finally:
            bob.stop()

    # --- the MITM ignores its own echoed-back broadcast ----------------------
    def test_15_mitm_ignores_its_own_broadcast(self):
        # A forgery the MITM sends echoes back to its own listener; it must not
        # appear as an intercepted message and must never be jammed, in either mode.
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        own = b"\x44" * 16
        mitm._own_mids.add(own)
        try:
            mitm.set_block(True)
            self.assertTrue(mitm._on_chunk(own, 1, 0, b"x", ("1.2.3.4", 7000)))   # dropped while blocking
            mitm.set_block(False)
            self.assertTrue(mitm._on_chunk(own, 1, 0, b"x", ("1.2.3.4", 7000)))   # dropped while passive
            self.assertEqual(mitm.intercepts, [])                                 # so it is never listed
        finally:
            mitm.stop()

    # --- tampering reaches the receiver PLAYABLE but still flagged TAMPERED ---
    def test_14_tampered_full_message_is_playable_and_flagged(self):
        import crypto_layers as cl
        import net
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        orig_req = net.request
        net.request = lambda ip, p, hdr, **k: ({"type": "pubkey"}, [bob.public_key.export_key()])
        try:
            alice = self._peer("Alice", port)
            bob.pin_contact("Alice", alice.public_key.export_key(), LOOPBACK, 0)
            meta = {"from": "Alice", "to": "Bob", "msg_id": "edit1", "timestamp": "t"}
            sealed = cl.seal(self.voice, meta, bob.public_key, alice.private_key)
            header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex}
            parts = [sealed.enc_keys, sealed.ciphertext, sealed.signature]
            mitm = mc.MitmChannel(port=port, log=quiet, broadcast_addr=LOOPBACK,
                                  data_root=self.tmp, receiver_ip=LOOPBACK)
            icpt = mitm._add_intercept(header, parts, ("1.2.3.4", 7000))
            icpt.recovered_audio = self.voice            # as if 'Factor RSA-256 & decrypt' had run
            mitm.tamper_full(0)                          # bleep sections + re-seal + resend
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.status, pc.STATUS_TAMPERED)   # MITM's signature does not match Alice
            self.assertIsNotNone(msg.audio)                    # yet it decrypts and plays
            self.assertNotEqual(msg.audio, self.voice)         # the audio was altered (bleeped)
            self.assertEqual(audio_io.wav_info(msg.audio)["seconds"],
                             audio_io.wav_info(self.voice)["seconds"])  # same length
        finally:
            net.request = orig_req
            bob.stop()

    # --- full-mode forge re-sends the RSA-broken audio, still caught ----------
    def test_20_full_forge_resends_real_audio_but_is_flagged(self):
        import crypto_layers as cl
        import net
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        orig_req = net.request
        net.request = lambda ip, p, hdr, **k: ({"type": "pubkey"}, [bob.public_key.export_key()])
        try:
            alice = self._peer("Alice", port)
            bob.pin_contact("Alice", alice.public_key.export_key(), LOOPBACK, 0)
            meta = {"from": "Alice", "to": "Bob", "msg_id": "forge1", "timestamp": "t"}
            sealed = cl.seal(self.voice, meta, bob.public_key, alice.private_key)
            header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex}
            mitm = mc.MitmChannel(port=port, log=quiet, broadcast_addr=LOOPBACK,
                                  data_root=self.tmp, receiver_ip=LOOPBACK)
            icpt = mitm._add_intercept(header, [sealed.enc_keys, sealed.ciphertext, sealed.signature],
                                       ("1.2.3.4", 7000))
            self.assertRaises(RuntimeError, mitm.forge_full, 0)   # must break RSA first
            icpt.recovered_audio = self.voice                    # as if RSA had been broken
            mitm.forge_full(0)
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.status, pc.STATUS_TAMPERED)     # genuine audio, forged signature
            self.assertEqual(msg.audio, self.voice)              # the real recovered voice, re-sent
        finally:
            net.request = orig_req
            bob.stop()

    # --- factoring the SENDER's key makes the forgery pass as VERIFIED --------
    def test_27_factoring_sender_key_makes_forgery_verified(self):
        import crypto_layers as cl
        import factoring
        import net
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        orig_req, orig_fac = net.request, factoring.factor_semiprime
        try:
            alice = self._peer("Alice", port)
            bob.pin_contact("Alice", alice.public_key.export_key(), LOOPBACK, 0)
            # the MITM fetches Alice's key from her IP (1.2.3.4) and Bob's from the receiver IP
            net.request = lambda ip, p, hdr, **k: (
                ({"type": "pubkey"}, [alice.public_key.export_key()]) if ip == "1.2.3.4"
                else ({"type": "pubkey"}, [bob.public_key.export_key()]))
            factoring.factor_semiprime = lambda n: tuple(sorted(
                (int(alice.private_key.p), int(alice.private_key.q))))
            meta = {"from": "Alice", "to": "Bob", "msg_id": "orig1", "timestamp": "t"}
            sealed = cl.seal(self.voice, meta, bob.public_key, alice.private_key)
            header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex}
            mitm = mc.MitmChannel(port=port, log=quiet, broadcast_addr=LOOPBACK,
                                  data_root=self.tmp, receiver_ip=LOOPBACK)
            icpt = mitm._add_intercept(header, [sealed.enc_keys, sealed.ciphertext, sealed.signature],
                                       ("1.2.3.4", 7000))
            icpt.recovered_audio = self.voice                    # as if RSA had been broken for the audio
            self.assertFalse(mitm.can_impersonate("Alice"))
            self.assertEqual(mitm.factor_sender_key(0), "Alice")  # fetch + factor Alice's key
            self.assertTrue(mitm.can_impersonate("Alice"))
            mitm.forge_full(0)                                    # now signed AS Alice
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.status, pc.STATUS_VERIFIED)     # accepted as genuine - undetectable
            self.assertEqual(msg.audio, self.voice)
        finally:
            net.request, factoring.factor_semiprime = orig_req, orig_fac
            bob.stop()

    # --- rolling voice reference: more cracked messages -> longer clone sample ---
    def test_28_voice_reference_accumulates_per_sender_and_caps(self):
        import audio_io
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        try:
            self.assertEqual(mitm.reference_seconds("Alice"), 0.0)
            self.assertIsNone(mitm.reference_for("Alice"))
            self.assertAlmostEqual(mitm.add_voice_reference(
                "Alice", audio_io.make_tone(seconds=2.0, rate=16000)), 2.0, places=1)
            self.assertAlmostEqual(mitm.add_voice_reference(
                "Alice", audio_io.make_tone(seconds=3.0, rate=16000)), 5.0, places=1)  # accumulates
            self.assertAlmostEqual(audio_io.wav_info(mitm.reference_for("Alice"))["seconds"],
                                   5.0, places=1)                       # concatenated into one clip
            self.assertEqual(mitm.reference_seconds("Bob"), 0.0)        # senders are separate
            total = mitm.add_voice_reference("Alice",                   # cap drops the oldest clips
                                             audio_io.make_tone(seconds=mc.REF_MAX_SECONDS, rate=16000))
            self.assertLessEqual(total, mc.REF_MAX_SECONDS + 0.5)
        finally:
            mitm.stop()

    def test_29_forge_clones_from_the_accumulated_reference(self):
        import audio_io
        import voice_mimic
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        try:
            header = {"type": "voice", "mode": "full", "from": "Alice", "to": "Bob",
                      "msg_id": "m", "timestamp": "t"}
            icpt = mitm._add_intercept(header, [b"k", b"c", b"s"], ("1.2.3.4", 7000))
            icpt.recovered_audio = audio_io.make_tone(seconds=1.0, rate=16000)   # single message
            mitm.add_voice_reference("Alice", audio_io.make_tone(seconds=2.0, rate=16000))
            mitm.add_voice_reference("Alice", audio_io.make_tone(seconds=3.0, rate=16000))
            captured = {}
            om, osf = voice_mimic.mimic, mitm._send_full_as_sender
            voice_mimic.mimic = lambda text, reference_wav=None, **k: (
                captured.__setitem__("ref", reference_wav), audio_io.make_tone(seconds=0.2))[1]
            mitm._send_full_as_sender = lambda icpt, audio, **k: True
            try:
                mitm.forge_ai_voice(0, "hello there")
            finally:
                voice_mimic.mimic, mitm._send_full_as_sender = om, osf
            # it cloned from the 5 s accumulated profile, not the 1 s single message
            self.assertAlmostEqual(audio_io.wav_info(captured["ref"])["seconds"], 5.0, places=1)
        finally:
            mitm.stop()

    # --- the MITM factors the weak RSA and opens full mode -------------------
    def test_16_mitm_factors_rsa_and_decrypts_full(self):
        import crypto_layers as cl
        import factoring
        import net
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        try:
            alice = self._peer("Alice", port)
            meta = {"from": "Alice", "to": "Bob", "msg_id": "r1", "timestamp": "t"}
            sealed = cl.seal(self.voice, meta, bob.public_key, alice.private_key)
            header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex}
            parts = [sealed.enc_keys, sealed.ciphertext, sealed.signature]
            mitm = mc.MitmChannel(port=port, log=quiet, broadcast_addr=LOOPBACK,
                                  data_root=self.tmp, receiver_ip=LOOPBACK)
            mitm._add_intercept(header, parts, ("1.2.3.4", 7000))
            # stub the factoring (feed the real primes) and the key fetch
            primes = tuple(sorted((int(bob.private_key.p), int(bob.private_key.q))))
            of, orq = factoring.factor_semiprime, net.request
            factoring.factor_semiprime = lambda n: primes
            net.request = lambda ip, p, hdr, **k: ({"type": "pubkey"}, [bob.public_key.export_key()])
            try:
                mitm.break_rsa(0)
            finally:
                factoring.factor_semiprime = of
                net.request = orq
            self.assertEqual(mitm.intercepts[0].recovered_audio, self.voice)
        finally:
            bob.stop()

    # --- receiver + MITM on ONE laptop: the MITM relays so the receiver still gets it ---
    def test_17_mitm_binds_wildcard_so_it_sniffs_broadcast(self):
        # Regression (3 separate machines): a separate-device MITM only ever sees the
        # BROADCAST copy - the sender unicasts its loss-protection copy to the RECEIVER's
        # IP, never to the attacker. The sniffer was bound to this laptop's specific LAN
        # IP, which on Windows does not receive limited broadcast (255.255.255.255), so
        # the MITM captured nothing. It must bind the wildcard address instead.
        import socket as _socket
        import uuid
        import net
        port = free_udp_port()
        mitm = mc.MitmChannel(port=port, data_root=self.tmp, log=quiet,
                              broadcast_addr="255.255.255.255")   # real-network mode
        try:
            self.assertEqual(mitm.listener.addr, "")             # wildcard, so broadcast arrives
            mitm.start()
            header = {"type": "voice", "mode": "full", "from": "Alice", "to": "Bob"}
            blob = net.frame_bytes(header, [b"keys", b"cipher", b"sig"])
            snd = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            snd.sendto(net.pack_chunk(uuid.uuid4().bytes, 1, 0, blob), ("127.0.0.1", mitm.port))
            snd.close()
            self.assertTrue(wait_until(lambda: mitm.intercepts))
            self.assertEqual(mitm.intercepts[-1].header["from"], "Alice")
        finally:
            mitm.stop()

    def test_18_long_message_paces_per_burst_and_reassembles(self):
        # Regression: a per-chunk sub-ms sleep rounds up to ~15 ms on Windows, so a
        # ~4000-chunk (1-minute) message took ~60 s to send and the receiver dropped
        # it after 20 s. Pacing must be per burst (not per chunk), and the whole
        # many-chunk frame must still reassemble.
        import net
        port = free_udp_port()
        got = []
        receiver = net.BroadcastListener(port=port, handler=lambda h, p, a: got.append((h, p)))
        receiver.start()
        payload = b"L" * (200 * net.BC_CHUNK)           # ~200 chunks: several bursts
        sleeps = []
        orig_sleep = time.sleep
        time.sleep = lambda s: sleeps.append(s)         # count pacing pauses, don't actually wait
        try:
            _, n, _ = net.broadcast_frame({"type": "voice"}, [payload], port=port, addr=LOOPBACK)
        finally:
            time.sleep = orig_sleep
        try:
            self.assertGreater(n, 100)
            self.assertLessEqual(len(sleeps), n // net.BC_BURST + 1)   # not one sleep per chunk
            self.assertTrue(wait_until(lambda: got))
            self.assertEqual(got[-1][1][0], payload)                  # reassembled intact
        finally:
            receiver.stop()

    def test_19_slow_sender_is_not_reaped_midflight(self):
        # Regression for the receiver half of the fix: while a multi-chunk message is
        # still arriving, each new chunk must refresh its reassembly timer, so a sweep
        # that lands between chunks does not drop the half-built message. Driven through
        # _take/_drop_stale directly with a tiny _BC_STALE so it runs in a fraction of a second.
        import net
        received = []
        lis = net.BroadcastListener(handler=lambda h, p, a: received.append(p))
        old_stale = net._BC_STALE
        net._BC_STALE = 0.3
        try:
            payload = b"Z" * (2 * net.BC_CHUNK + 500)
            blob = net.frame_bytes({"type": "voice"}, [payload])
            chunks = [blob[i:i + net.BC_CHUNK] for i in range(0, len(blob), net.BC_CHUNK)]
            self.assertGreaterEqual(len(chunks), 3)
            mid, src = b"\x07" * 16, ("10.0.0.5", 7000)
            feed = lambda i: lis._take(net.pack_chunk(mid, len(chunks), i, chunks[i]), src)
            feed(0)
            time.sleep(0.2); lis._drop_stale()
            feed(1)
            time.sleep(0.2); lis._drop_stale()      # ~0.4 s since chunk 0 > _BC_STALE: kept only if refreshed
            for i in range(2, len(chunks)):
                feed(i)
            self.assertEqual(received, [[payload]])  # completed, not reaped
        finally:
            net._BC_STALE = old_stale


class TestReassemblerConcurrency(unittest.TestCase):
    def test_31_partial_store_is_thread_safe(self):
        # _partial is written from the socket loop AND inject() (the ARP-spoof sniffer) at once. Hammer
        # _take from several threads while another sweeps _drop_stale; without the lock the sweep's
        # iteration raises "dictionary changed size during iteration".
        import random
        import threading
        import net
        M, N = 50, 10
        got, errs = [], []
        glock = threading.Lock()

        def handler(h, p, a):
            with glock:
                got.append(h["i"])

        lis = net.BroadcastListener(handler=handler)
        items = []
        for i in range(M):
            mid = i.to_bytes(16, "big")
            blob = net.frame_bytes({"i": i}, [bytes([i & 0xFF]) * 400])
            size = max(1, (len(blob) + N - 1) // N)
            chunks = [blob[k:k + size] for k in range(0, len(blob), size)]
            for idx, c in enumerate(chunks):
                items.append(net.pack_chunk(mid, len(chunks), idx, c))
        random.Random(1).shuffle(items)

        done = threading.Event()

        def feeder(share):
            try:
                for pkt in share:
                    lis._take(pkt, ("x", 1))
            except Exception as exc:                  # a dict-race RuntimeError would land here
                errs.append(exc)

        def sweeper():
            while not done.is_set():
                try:
                    lis._drop_stale()
                except Exception as exc:
                    errs.append(exc)

        sw = threading.Thread(target=sweeper)
        sw.start()
        T = 4
        threads = [threading.Thread(target=feeder, args=(items[t::T],)) for t in range(T)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        done.set()
        sw.join()
        self.assertEqual(errs, [])                     # no "dictionary changed size during iteration"
        self.assertEqual(sorted(got), list(range(M)))  # every message reassembled exactly once


if __name__ == "__main__":
    unittest.main(verbosity=2)
