"""
mitm_core.py (project v2) - the Man-In-The-Middle on the broadcast channel.

The MITM no longer sits in the route. It just listens on the shared UDP voice
channel, so it receives every broadcast - like any other device on the hotspot.
It can also broadcast its own frames to forge messages.

What it can do:
  * SNIFF every message (full or autokey).
  * CRYPTANALYSE an autokey message: recover the keyword from the known WAV
    header, decrypt the recording, and so obtain a sample of the sender's voice.
  * FORGE in autokey mode: with the recovered keyword it broadcasts a new
    message as the sender - a typed sentence spoken in a mimic of the sender's
    voice (voice_mimic.py), or any WAV. The receiver has no signature to check,
    so it cannot tell.
  * FORGE in full mode: it can still try, but it must sign with its own key, so
    the receiver's signature check rejects it.
  * REPLAY a captured message.
"""

from __future__ import annotations

import concurrent.futures as cf
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from Crypto.PublicKey import RSA
from Crypto.Util.number import inverse

import analysis
import audio_io
import autokey
import crypto_layers as cl
import factoring
import net
import voice_mimic


@dataclass
class Intercept:
    index: int
    time: str
    src: str
    header: dict
    parts: list
    note: str = ""
    recovered_keyword: bytes | None = None
    recovered_audio: bytes | None = None

    @property
    def mode(self) -> str:
        return self.header.get("mode", "full")

    @property
    def ciphertext(self) -> bytes:
        return self.parts[0] if self.mode == "autokey" else self.parts[1]

    @property
    def label(self) -> str:
        h = self.header
        return f"{h.get('from', '?')} -> {h.get('to', '?')} [{self.mode}]"


class MitmChannel:
    def __init__(self, port: int = net.BROADCAST_PORT, data_root: str | Path = cl.DATA_HOME,
                 log=None, on_intercept=None, broadcast_addr: str = "255.255.255.255",
                 receiver_ip: str = ""):
        self.dir = Path(data_root) / "_mitm"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log = log or (lambda msg, level="info": print(f"[MITM] {msg}"))
        self.on_intercept = on_intercept or (lambda icpt: None)
        self.broadcast_addr = broadcast_addr
        self.receiver_ip = receiver_ip
        self.attacker_key = cl.load_or_create_identity(self.dir / "attacker_private_key.pem")
        self.intercepts: list[Intercept] = []
        self.block_enabled = False          # "jam": corrupt real messages on the channel
        self._jammed: set[bytes] = set()     # message ids already being jammed
        self._captured: set[bytes] = set()   # jammed ids already shown as an intercept
        self._capture: dict[bytes, dict] = {}   # real chunks of a message being jammed
        self._own_mids: set[bytes] = set()   # ids the MITM broadcast itself (never jam those)
        # Co-located receiver support (the real-network case, not the loopback
        # tests). When the receiver runs on the SAME laptop, both apps open UDP
        # 7000; Windows hands an incoming unicast to only ONE of the two sockets,
        # and on a hotspot that drops broadcast the sender's unicast fallback is the
        # only copy that arrives - so the receiver gets nothing. We bind this socket
        # to the laptop's LAN IP, which beats the receiver's wildcard bind for that
        # unicast deterministically, then _on_chunk repeats each real chunk to
        # loopback so the receiver reassembles it too. On the loopback test channel
        # we keep the old wildcard bind and skip the relay, so nothing duplicates.
        self._coloc_relay = not self.broadcast_addr.startswith("127.")
        self._relay: socket.socket | None = None     # loopback sender, made on first use
        self.listener = net.BroadcastListener(
            port, self._on_frame, on_error=lambda exc: self.log(f"Channel error: {exc}", "warn"),
            addr=net.primary_ip() if self._coloc_relay else "", on_chunk=self._on_chunk)

    @property
    def port(self) -> int:
        return self.listener.port

    def start(self) -> None:
        self.listener.start()
        self.log(f"Sniffing the voice channel on UDP {self.port}  "
                 f"(my IPs: {', '.join(net.all_ipv4())})", "ok")

    def stop(self) -> None:
        self.listener.stop()
        if self._relay is not None:
            try:
                self._relay.close()
            except OSError:
                pass

    def _relay_to_local_receiver(self, mid: bytes, n: int, index: int, payload: bytes) -> None:
        """Repeat one captured real chunk to loopback for a receiver sharing this
        laptop. We won the sender's unicast (specific-IP bind), so without this the
        co-located receiver would get nothing. Loopback never leaves the host, and
        our own specific-bound socket does not receive it, so there is no echo."""
        if self._relay is None:
            self._relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._relay.sendto(net.pack_chunk(mid, n, index, payload), ("127.0.0.1", self.port))
        except OSError:
            pass

    def set_block(self, enabled: bool) -> None:
        """Turn the channel 'jam' on or off. When on, each new message from
        someone else is corrupted so the receiver cannot read it."""
        self.block_enabled = enabled
        if not enabled:
            # Only clear the sets here (GUI thread). _capture is a dict the listener
            # thread iterates in _drop_stale_captures; clearing it here could raise
            # "dict changed size during iteration". The listener ages it out instead.
            self._jammed.clear()
            self._captured.clear()
        self.log(f"Block delivery (jam) {'ON - real messages will be corrupted on the channel' if enabled else 'OFF'}.",
                 "bad" if enabled else "info")

    # --------------------------------------------------------- blocking (jam)
    def _on_chunk(self, mid: bytes, n: int, index: int, payload: bytes, src) -> bool:
        """Runs for every datagram before reassembly. Returns True to drop it.

        The MITM is on the same channel it attacks, so its OWN broadcasts (forged,
        tampered or replayed) echo back to this listener. We drop those first: the
        MITM must not list its own message as an 'intercepted' one, and must never
        jam its own traffic. The real receiver is a different machine and still
        gets the frame.

        While blocking, the MITM floods garbage (so the receiver gets corruption)
        but still CAPTURES the real chunks for itself: its own garbage carries
        JAM_TAG, so it keeps the untagged real chunks and shows the message as an
        intercept it can decrypt - before the receiver can use it."""
        if mid in self._own_mids:
            return True                      # my own broadcast echo: ignore it entirely
        if not self.block_enabled:
            # Not jamming: forward to a co-located receiver (loopback), then let the
            # chunk reassemble here too so we also intercept it. When jamming, we fall
            # through and do NOT forward, so Block delivery really denies the receiver.
            if self._coloc_relay:
                self._relay_to_local_receiver(mid, n, index, payload)
            return False
        if payload[:len(net.JAM_TAG)] == net.JAM_TAG:
            return True                      # my own garbage echo: drop, never capture
        if mid in self._captured:
            return True                      # already captured + shown this message
        if mid not in self._jammed:          # first real chunk: start jamming the receiver
            self._jammed.add(mid)
            self.log(f"BLOCK: jamming message {mid.hex()[:8]} ({n} chunks) from the receiver, "
                     f"and capturing it for myself ...", "bad")
            threading.Thread(target=net.flood_garbage, args=(mid, n),
                             kwargs={"port": self.port, "addr": self.broadcast_addr}, daemon=True).start()
        cap = self._capture.setdefault(mid, {"chunks": {}, "t": time.time()})
        cap["chunks"][index] = payload
        if len(cap["chunks"]) == n:          # I now have the whole real message
            self._capture.pop(mid, None)
            self._captured.add(mid)
            blob = b"".join(cap["chunks"][i] for i in range(n))
            try:
                header, parts = net.parse_frame_bytes(blob)
                self._add_intercept(header, parts, src, note="BLOCKED (jammed; receiver gets static)")
                self.log("  Captured the whole message before the receiver could use it - "
                         "select it and Listen / Cryptanalyse.", "bad")
            except Exception as exc:
                self.log(f"  Captured a jammed message but could not parse it: {exc}", "warn")
        self._drop_stale_captures()
        return True

    def _drop_stale_captures(self) -> None:
        now = time.time()
        for mid in [m for m, c in self._capture.items() if now - c["t"] > 20.0]:
            self._capture.pop(mid, None)

    # ----------------------------------------------------- network discovery
    def discover_receivers(self, port: int = net.DEFAULT_PEER_PORT, timeout: float = 0.25):
        """Scan this laptop's subnet(s) for a running key-exchange service (the
        receiver). Returns [{ip, name, fingerprint}] for every host that answers."""
        mine = set(net.all_ipv4()) | {"127.0.0.1"}
        candidates, seen = [], set()
        for ip in net.all_ipv4():
            if ip.count(".") == 3:
                prefix = ip.rsplit(".", 1)[0]
                for host in range(1, 255):
                    c = f"{prefix}.{host}"
                    if c not in seen:
                        seen.add(c)
                        candidates.append(c)
        self.log(f"Scanning {len(candidates)} addresses on TCP {port} for the receiver ...", "step")

        def probe(ip):
            if ip in mine:
                return None
            try:
                resp, _ = net.request(ip, port, {"type": "pubkey_request"}, timeout=timeout)
                if resp.get("type") == "pubkey":
                    return {"ip": ip, "name": resp.get("name", "?"),
                            "fingerprint": resp.get("fingerprint", "")}
            except Exception:
                return None
            return None

        found, seen_fp = [], set()
        with cf.ThreadPoolExecutor(max_workers=64) as ex:
            for r in ex.map(probe, candidates):
                if r and r["fingerprint"] not in seen_fp:   # one entry per host (ignore IP aliases)
                    seen_fp.add(r["fingerprint"])
                    found.append(r)
                    self.log(f"  FOUND receiver '{r['name']}' at {r['ip']}  (fingerprint {r['fingerprint']})", "bad")
        if not found:
            self.log("  No receiver answered. Is it started, and on this subnet?", "warn")
        return found

    # ------------------------------------------------------------- sniffing
    def _add_intercept(self, header: dict, parts: list, addr, note: str = "") -> Intercept:
        icpt = Intercept(len(self.intercepts), datetime.now().strftime("%H:%M:%S"),
                         addr[0] if addr else "?", dict(header), list(parts), note=note)
        self.intercepts.append(icpt)
        self._report(icpt)
        self.on_intercept(icpt)
        return icpt

    def _on_frame(self, header: dict, parts: list, addr):
        if header.get("type") not in ("voice", "voice_autokey"):
            return
        self._add_intercept(header, parts, addr)

    def _report(self, icpt: Intercept) -> None:
        ct = icpt.ciphertext
        self.log(f"INTERCEPTED #{icpt.index}: {icpt.label}, msg "
                 f"{str(icpt.header.get('msg_id'))[:8]}, {len(ct):,} B", "step")
        if icpt.mode == "autokey":
            self.log("  Weak autokey cipher: no key exchange, no signature. "
                     "Crackable by known-plaintext on the WAV header.", "warn")
        else:
            self.log(f"  Full mode. Entropy {analysis.shannon_entropy(ct):.3f} bits/byte "
                     f"(8 = random), chi-square {analysis.chi_square_uniform(ct):,.0f}, "
                     f"WAV markers: {analysis.find_plaintext_markers(ct) or 'none'}", "info")

    # --------------------------------------------------------- cryptanalysis
    def cryptanalyse(self, index: int) -> str:
        icpt = self.intercepts[index]
        if icpt.mode != "autokey":
            return ("This is a full-mode message (DES+AES+RSA-256). Autokey cryptanalysis "
                    "does not apply; without the keys it is only static.")
        self.log(f"Cryptanalysing #{index}: trying the known WAV header against every "
                 f"keyword length ...", "step")
        result = autokey.break_autokey(icpt.ciphertext)
        if not result:
            icpt.note = "cryptanalysis failed"
            return "Could not recover the keyword (not a WAV, or keyword too long)."
        keyword, plaintext, m, rate = result
        icpt.recovered_keyword, icpt.recovered_audio = keyword, plaintext
        icpt.note = f"CRACKED key={keyword!r}"
        path = self.dir / f"cracked_{index}_{icpt.header.get('from', 'x')}.wav"
        path.write_bytes(plaintext)
        self.log(f"  RECOVERED keyword {keyword!r} (length {m}, assuming {rate} Hz)", "bad")
        self.log(f"  Decrypted the voice and saved it to {path.name} - I now have a "
                 f"sample of the sender's voice.", "bad")
        return (f"Keyword recovered: {keyword!r} (length {m}).\n"
                f"The whole voice message was decrypted and saved as {path.name}.\n"
                f"With this keyword the MITM can read and forge messages freely.")

    # --------------------------------------------------------------- forgery
    def _broadcast_own(self, header: dict, parts: list):
        """Broadcast a frame the MITM made, and remember its id so our own jam
        (if blocking is on) never corrupts our own forgery. The id is registered
        BEFORE sending, because the frame echoes back to our listener at once.
        Also unicast to the receiver's IP (when known) so a forgery arrives even
        on networks that block broadcast, exactly like a real sender does now."""
        mid = uuid.uuid4().bytes
        self._own_mids.add(mid)
        unicast = [self.receiver_ip] if self.receiver_ip else []
        return net.broadcast_frame(header, parts, port=self.port, addr=self.broadcast_addr,
                                   mid=mid, unicast=unicast)

    def inject_autokey(self, from_name: str, to_name: str, audio: bytes, keyword: bytes,
                       note: str = "FORGED", src_ip: str = ""):
        header = {"type": "voice_autokey", "mode": "autokey", "from": from_name, "to": to_name,
                  "msg_id": uuid.uuid4().hex,
                  "timestamp": datetime.now().isoformat(timespec="seconds")}
        if src_ip:
            header["src_ip"] = src_ip        # make it look like it came from the sender's IP
        ct = autokey.autokey_encrypt(keyword, audio)
        self._broadcast_own(header, [ct])
        origin = f" from the sender's IP {src_ip}" if src_ip else ""
        self.log(f"ACTIVE ATTACK: broadcast a {note} autokey message as '{from_name}'{origin} "
                 f"to '{to_name}' ({len(audio):,} B voice). The receiver cannot verify it.", "bad")

    def forge_ai_voice(self, index: int, text: str, voice_index: int = 0):
        """Mimic the sender's voice saying `text`, then send it as the sender."""
        icpt = self.intercepts[index]
        if icpt.recovered_keyword is None:
            raise RuntimeError("cryptanalyse this autokey message first to recover the keyword")
        engine = "Coqui XTTS v2 clone" if voice_mimic.xtts_available() else "pyttsx3 simulation"
        self.log(f"Synthesising '{text[:40]}...' in a mimic of "
                 f"'{icpt.header.get('from')}'s voice ({engine}) ...", "step")
        try:
            fake = voice_mimic.mimic(text, reference_wav=icpt.recovered_audio,
                                     voice_index=voice_index, log=self.log)
            self.log(f"  Voice engine used: {voice_mimic.LAST_ENGINE}", "dim")
        except Exception as exc:
            self.log(f"  Voice synthesis unavailable ({exc}); using a plain siren tone.", "warn")
            fake = audio_io.make_tone(seconds=4, freqs=(900.0, 600.0))
        path = self.dir / f"forged_ai_{index}.wav"
        path.write_bytes(fake)
        self.inject_autokey(icpt.header.get("from", "?"), icpt.header.get("to", "?"),
                            fake, icpt.recovered_keyword, note="AI-VOICE", src_ip=icpt.src)
        return str(path)

    def forge_full(self, index: int, audio: bytes):
        """Full-mode forgery: needs the receiver's public key, and is caught by the signature."""
        if not self.receiver_ip:
            raise RuntimeError("set the receiver's IP so the MITM can fetch its public key")
        icpt = self.intercepts[index]
        resp, parts = net.request(self.receiver_ip, net.DEFAULT_PEER_PORT,
                                  {"type": "pubkey_request"}, timeout=15)
        if not parts:
            raise RuntimeError(f"could not fetch the receiver's public key ({resp.get('type')})")
        receiver_pub = RSA.import_key(parts[0])
        meta = {k: icpt.header.get(k) for k in cl.SIGNED_FIELDS}
        meta["msg_id"] = uuid.uuid4().hex
        self.log(f"ACTIVE ATTACK: forging a full-mode message as '{meta.get('from')}', "
                 f"signed with the MITM's OWN key (fingerprint {resp.get('fingerprint')})", "bad")
        sealed = cl.seal(audio, meta, receiver_pub, self.attacker_key,
                         log=lambda m, lvl="info": self.log("  [forge] " + m, "dim"))
        header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex,
                  "src_ip": icpt.src}        # claim to come from the sender's IP
        self._broadcast_own(header, [sealed.enc_keys, sealed.ciphertext, sealed.signature])
        self.log("  The receiver's pinned key for the sender will not match this "
                 "signature, so it should be flagged TAMPERED.", "warn")

    def tamper_full(self, index: int, n_bytes: int = 8) -> int:
        """Edit an intercepted FULL-mode message and re-broadcast it AS the sender.

        We flip a few ciphertext bytes but keep the sender's original header - its
        signed digest and its signature included. The receiver recomputes the
        SHA-256 digest over the changed bytes, finds it no longer matches the digest
        the sender signed, and the signature check fails: the message is flagged
        TAMPERED. This is the integrity (digest) demo. Pair it with Block delivery so
        the receiver gets only this edited copy, not the clean original too."""
        icpt = self.intercepts[index]
        if icpt.mode != "full":
            raise RuntimeError("the digest demo needs a FULL-mode message; autokey carries no "
                               "signature or digest to break.")
        header = dict(icpt.header)
        parts = list(icpt.parts)                  # [enc_keys, ciphertext, signature]
        ct = bytearray(parts[1])
        if not ct:
            raise RuntimeError("this intercept has no ciphertext to edit")
        n = min(n_bytes, len(ct))
        step = max(1, len(ct) // n)               # spread the edits across the message
        for i in range(n):
            ct[min(len(ct) - 1, i * step)] ^= 0xFF
        parts[1] = bytes(ct)
        header["src_ip"] = icpt.src               # still looks like it came from the sender
        self._broadcast_own(header, parts)
        self.log(f"ACTIVE ATTACK: edited {n} ciphertext byte(s) of message "
                 f"{str(header.get('msg_id'))[:8]} and re-broadcast it as '{header.get('from')}' "
                 f"to '{header.get('to')}'. The sender's signed digest "
                 f"{str(header.get('digest'))[:16]}... no longer matches the changed bytes, so the "
                 f"receiver's signature check must flag it TAMPERED.", "bad")
        return n

    def replay(self, index: int):
        icpt = self.intercepts[index]
        self._broadcast_own(icpt.header, icpt.parts)
        self.log(f"ACTIVE ATTACK: re-broadcast captured message #{index} "
                 f"({str(icpt.header.get('msg_id'))[:8]}) unchanged.", "bad")

    def try_rsa(self, index: int) -> str:
        icpt = self.intercepts[index]
        if icpt.mode != "full":
            return "This is an autokey message - there is no RSA key block here."
        try:
            cl.unwrap_keys(self.attacker_key, icpt.parts[0])
            return "Unexpected: the key block opened with the MITM's key."
        except (ValueError, TypeError) as exc:
            return (f"Unwrapping the {len(icpt.parts[0])}-byte RSA-256 key blocks with the "
                    f"MITM's own key FAILED ({exc}). The keys were wrapped with the "
                    f"receiver's public key - but a 256-bit RSA modulus is itself weak and can "
                    f"be FACTORED offline. Use 'Factor RSA-256 & decrypt' to actually break it.")

    def break_rsa(self, index: int) -> str:
        """Break a full-mode message by FACTORING the receiver's weak RSA.

        DES and AES are strong, but their session keys are sealed inside a 256-bit
        RSA block, and a 256-bit modulus is factorable. We fetch the receiver's
        public key, factor its modulus into p*q, rebuild the private key, unwrap
        the DES and AES session keys, and decrypt the voice. The factoring uses
        yafu (native, seconds for 256 bits); the caller still runs it in a
        background thread so the GUI stays responsive."""
        icpt = self.intercepts[index]
        if icpt.mode != "full":
            raise RuntimeError("full-mode message needed - autokey carries no RSA to factor")
        if not self.receiver_ip:
            raise RuntimeError("set the receiver's IP so I can fetch its public key to factor")
        resp, parts = net.request(self.receiver_ip, net.DEFAULT_PEER_PORT,
                                  {"type": "pubkey_request"}, timeout=15)
        if not parts:
            raise RuntimeError(f"could not fetch the receiver's public key ({resp.get('type')})")
        pub = RSA.import_key(parts[0])
        n, e = int(pub.n), int(pub.e)
        self.log(f"Fetched the receiver's public key ({n.bit_length()}-bit modulus). Factoring it "
                 f"with yafu (native sieve) - a 256-bit key falls in seconds ...", "step")
        p, q = factoring.factor_semiprime(n)
        d = inverse(e, (p - 1) * (q - 1))
        try:
            priv = RSA.construct((n, e, d, p, q))
        except ValueError:
            priv = RSA.construct((n, e, d, q, p))         # pycryptodome is picky about p vs q order
        self.log("  FACTORED the modulus into p and q and rebuilt the receiver's private key.", "bad")
        des_key, aes_key = cl.unwrap_keys(priv, icpt.parts[0])
        self.log(f"  Unwrapped the session keys:  DES={des_key.hex()}  AES={aes_key.hex()}", "bad")
        audio = cl.des_decrypt(des_key, cl.aes_decrypt(aes_key, icpt.parts[1]))
        path = self.dir / f"rsa_broken_{index}.wav"
        path.write_bytes(audio)
        icpt.recovered_audio = audio
        icpt.note = "FULL MODE BROKEN (RSA factored)"
        self.log(f"  Decrypted the full-mode voice and saved {path.name}. The 'unbreakable' "
                 f"DES+AES is wide open because its keys rode on a factorable 256-bit RSA.", "bad")
        return str(path)
