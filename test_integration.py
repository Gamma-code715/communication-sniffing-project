"""
Project v2 - INTEGRATION TESTS over the real UDP broadcast channel (loopback).

Each test keeps a single listener bound at a time (Windows delivers a loopback
unicast datagram to only one socket), which matches how the separate laptops
behave on a real hotspot. Run:  python -m unittest test_integration -v
"""

import os
import shutil
import socket
import tempfile
import time
import unittest

# keep the forgery test fast and offline: never load the 1.8 GB XTTS model here
os.environ["CS401_VOICE"] = "pyttsx3"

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
            header = {"type": "voice", "mode": "autokey", "from": "Alice", "to": "Bob"}
            blob = net.frame_bytes(header, [b"cipher"])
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

    # --- passive sniffing + cryptanalysis -----------------------------------
    def test_2_mitm_sniffs_and_cracks_autokey(self):
        port = free_udp_port()
        mitm = mc.MitmChannel(port=port, data_root=self.tmp, log=quiet, broadcast_addr=LOOPBACK)
        mitm.start()
        try:
            alice = self._peer("Alice", port)
            alice.broadcast_voice_autokey("Bob", self.voice, self.keyword)
            self.assertTrue(wait_until(lambda: mitm.intercepts))
            icpt = mitm.intercepts[-1]
            self.assertEqual(icpt.mode, "autokey")
            mitm.cryptanalyse(icpt.index)
            self.assertEqual(icpt.recovered_keyword, self.keyword)
            self.assertEqual(icpt.recovered_audio, self.voice)   # the sender's real voice
        finally:
            mitm.stop()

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
            self.assertIn("does not apply", mitm.cryptanalyse(icpt.index))
            self.assertIn("FAILED", mitm.try_rsa(icpt.index))
        finally:
            mitm.stop()

    # --- autokey reception has no authenticity ------------------------------
    def test_4_autokey_received_is_unverified(self):
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        bob.autokey_key = self.keyword
        try:
            alice = self._peer("Alice", port)
            alice.broadcast_voice_autokey("Bob", self.voice, self.keyword)
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.status, pc.STATUS_UNVERIFIED)
            self.assertEqual(msg.audio, self.voice)
        finally:
            bob.stop()

    # --- the headline attack: AI-voice forgery is accepted ------------------
    def test_5_ai_voice_forgery_accepted_in_autokey(self):
        # Phase 1: the MITM sniffs an autokey message and cracks it.
        port = free_udp_port()
        mitm = mc.MitmChannel(port=port, data_root=self.tmp, log=quiet, broadcast_addr=LOOPBACK)
        mitm.start()
        alice = self._peer("Alice", port)
        alice.broadcast_voice_autokey("Bob", self.voice, self.keyword)
        self.assertTrue(wait_until(lambda: mitm.intercepts))
        idx = mitm.intercepts[-1].index
        mitm.cryptanalyse(idx)
        mitm.stop()
        time.sleep(0.2)

        # Phase 2: the receiver listens; the MITM forges and broadcasts as Alice.
        bob = self._peer("Bob", port, listen=True)
        bob.autokey_key = self.keyword
        try:
            mitm.forge_ai_voice(idx, "Bob, please wire the money now.")
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.sender, "Alice")            # it claims to be Alice
            self.assertEqual(msg.status, pc.STATUS_UNVERIFIED)  # and the receiver cannot tell
            self.assertIsNotNone(msg.audio)                  # it plays the MITM's fake voice
        finally:
            bob.stop()

    # --- replay is still caught ---------------------------------------------
    def test_6_replay_detected_in_autokey(self):
        import autokey
        import net
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        bob.autokey_key = self.keyword
        try:
            alice = self._peer("Alice", port)
            alice.broadcast_voice_autokey("Bob", self.voice, self.keyword)
            self.assertTrue(wait_until(lambda: bob.inbox))
            first = bob.inbox[-1]
            self.assertEqual(first.status, pc.STATUS_UNVERIFIED)
            # re-broadcast the exact same frame (same msg_id)
            frame = {"type": "voice_autokey", "mode": "autokey", "from": "Alice",
                     "to": "Bob", "msg_id": first.msg_id, "timestamp": "t"}
            net.broadcast_frame(frame, [autokey.autokey_encrypt(self.keyword, self.voice)],
                                port=port, addr=LOOPBACK)
            self.assertTrue(wait_until(lambda: len(bob.inbox) >= 2))
            self.assertEqual(bob.inbox[-1].status, pc.STATUS_REPLAY)
        finally:
            bob.stop()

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

    # --- a forged message can claim to come from the sender's IP -------------
    def test_8_forgery_shows_sender_ip(self):
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        bob.autokey_key = self.keyword
        try:
            mitm = mc.MitmChannel(port=port, log=quiet, broadcast_addr=LOOPBACK, data_root=self.tmp)
            mitm.inject_autokey("Alice", "Bob", self.voice, self.keyword, src_ip="10.0.0.42")
            self.assertTrue(wait_until(lambda: bob.inbox))
            msg = bob.inbox[-1]
            self.assertEqual(msg.sender, "Alice")
            self.assertEqual(msg.from_addr, "10.0.0.42")        # the spoofed source IP, not the MITM's
        finally:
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

    # --- a jammed message is captured and can be decrypted by the MITM -------
    def test_11_jammed_message_captured_and_decryptable(self):
        import net
        import autokey
        orig = net.flood_garbage
        net.flood_garbage = lambda *a, **k: None                 # don't really flood in the test
        mitm = mc.MitmChannel(port=free_udp_port(), log=quiet, broadcast_addr=LOOPBACK,
                              data_root=self.tmp)
        try:
            mitm.set_block(True)
            ct = autokey.autokey_encrypt(self.keyword, self.voice)
            header = {"type": "voice_autokey", "mode": "autokey", "from": "Alice",
                      "to": "Bob", "msg_id": "jam1"}
            blob = net.frame_bytes(header, [ct])
            mid = b"\x33" * 16
            chunks = [blob[i:i + net.BC_CHUNK] for i in range(0, len(blob), net.BC_CHUNK)] or [b""]
            for i, c in enumerate(chunks):                        # deliver the real chunks
                mitm._on_chunk(mid, len(chunks), i, c, ("9.9.9.9", 7000))
            self.assertTrue(mitm.intercepts)                      # the MITM now sees it
            icpt = mitm.intercepts[-1]
            self.assertIn("BLOCKED", icpt.note)
            self.assertEqual(icpt.mode, "autokey")
            mitm.cryptanalyse(icpt.index)                         # and can decrypt it
            self.assertEqual(icpt.recovered_keyword, self.keyword)
            self.assertEqual(icpt.recovered_audio, self.voice)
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
            mitm._broadcast_own({"type": "voice_autokey"}, [b"x"])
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

    # --- autokey arrives by unicast even when broadcast is blocked -----------
    def test_13_autokey_unicast_delivers_when_broadcast_blocked(self):
        import net
        port = free_udp_port()
        bob = self._peer("Bob", port, listen=True)
        bob.autokey_key = self.keyword
        orig = net.all_ipv4
        net.all_ipv4 = lambda: []                     # no adapters: broadcast reaches nobody
        try:
            alice = self._peer("Alice", port)
            alice.broadcast_addr = "192.0.2.9"        # unreachable; only the unicast can arrive
            alice.broadcast_voice_autokey("Bob", self.voice, self.keyword, dest_ip=LOOPBACK)
            self.assertTrue(wait_until(lambda: bob.inbox))
            self.assertEqual(bob.inbox[-1].status, pc.STATUS_UNVERIFIED)
            self.assertEqual(bob.inbox[-1].audio, self.voice)
        finally:
            net.all_ipv4 = orig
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
        # the MITM captured nothing (neither full nor autokey). It must bind wildcard.
        import socket as _socket
        import uuid
        import net
        port = free_udp_port()
        mitm = mc.MitmChannel(port=port, data_root=self.tmp, log=quiet,
                              broadcast_addr="255.255.255.255")   # real-network mode
        try:
            self.assertEqual(mitm.listener.addr, "")             # wildcard, so broadcast arrives
            mitm.start()
            header = {"type": "voice", "mode": "autokey", "from": "Alice", "to": "Bob"}
            blob = net.frame_bytes(header, [b"cipher"])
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
