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
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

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
        self._on_send_progress: Optional[Callable[[int, int], None]] = None   # UI send meter
        # Bind the sniffer to the wildcard address (""), NOT this laptop's specific LAN
        # IP. On Windows a socket bound to a specific unicast IP does not receive limited
        # broadcast (255.255.255.255), and broadcast is the ONLY copy a separate-device
        # sniffer ever sees: the sender's unicast fallback is addressed to the receiver,
        # never to the MITM. The earlier specific-IP bind (so a receiver sharing the
        # MITM's laptop could still get the message via a loopback relay) made the MITM
        # deaf on a 3-machine setup - it captured neither full nor autokey traffic.
        # shortcut: this drops the co-located (receiver + MITM on one laptop) relay; the
        # real demo is three separate machines. To share one laptop, put the receiver on
        # a second machine, or add a loopback relay on its own dedicated UDP port.
        self.listener = net.BroadcastListener(
            port, self._on_frame, on_error=lambda exc: self.log(f"Channel error: {exc}", "warn"),
            addr="", on_chunk=self._on_chunk)
        self._arp = None                     # ArpSpoofer, for a hotspot that drops broadcast

    @property
    def port(self) -> int:
        return self.listener.port

    def start_arp_spoof(self, sender_ip: str, receiver_ip: str) -> None:
        """Intercept on a switched network that drops broadcast: poison the sender's and
        receiver's ARP so their traffic flows through us, and feed the captured voice into
        the same intercept pipeline the broadcast sniffer uses. Needs npcap + admin."""
        import arp_spoof
        self.stop_arp_spoof()
        self._arp = arp_spoof.ArpSpoofer(sender_ip, receiver_ip, self.listener.port,
                                         on_payload=self.listener.inject, log=self.log,
                                         is_blocking=lambda: self.block_enabled)
        self._arp.start()
        self.receiver_ip = receiver_ip       # so forge/tamper also unicast there

    def stop_arp_spoof(self) -> None:
        if self._arp is not None:
            self._arp.stop()
            self._arp = None

    def arp_sweep(self) -> list:
        """Live-host ARP sweep so the user can pick the sender/receiver to spoof. Returns
        [(ip, mac)], or [] if scapy/npcap/admin is missing (logged with a hint)."""
        import arp_spoof
        try:
            return arp_spoof.sweep_hosts()
        except Exception as exc:
            self.log(f"ARP sweep failed ({exc}); needs npcap + admin, or type the sender IP.", "warn")
            return []

    def start(self) -> None:
        self.listener.start()
        self.log(f"Sniffing the voice channel on UDP {self.port}  "
                 f"(my IPs: {', '.join(net.all_ipv4())})", "ok")

    def stop(self) -> None:
        self.stop_arp_spoof()
        self.listener.stop()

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
            return False                     # not jamming: let the chunk reassemble and intercept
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
                                   mid=mid, unicast=unicast, on_progress=self._on_send_progress)

    def _fetch_receiver_pubkey(self):
        """Fetch the receiver's public key over the TCP key-exchange port. Full-mode
        forging, tampering and RSA-breaking all need it (to wrap keys / to factor)."""
        if not self.receiver_ip:
            raise RuntimeError("set the receiver's IP so the MITM can fetch its public key")
        resp, parts = net.request(self.receiver_ip, net.DEFAULT_PEER_PORT,
                                  {"type": "pubkey_request"}, timeout=15)
        if not parts:
            raise RuntimeError(f"could not fetch the receiver's public key ({resp.get('type')})")
        return RSA.import_key(parts[0])

    def _send_full_as_sender(self, icpt: "Intercept", audio: bytes) -> None:
        """Seal `audio` as a full-mode message that CLAIMS to be from icpt's sender:
        wrapped with the receiver's REAL public key (so the receiver can unwrap and
        play it) but SIGNED with the MITM's OWN key (so the signature will not match
        the sender's pinned key and the receiver flags it TAMPERED). Shared by the
        full-mode forge (real recovered audio) and the tamper (audio with bleeps)."""
        receiver_pub = self._fetch_receiver_pubkey()
        meta = {k: icpt.header.get(k) for k in cl.SIGNED_FIELDS}
        meta["msg_id"] = uuid.uuid4().hex
        sealed = cl.seal(audio, meta, receiver_pub, self.attacker_key,
                         log=lambda m, lvl="info": self.log("  [full] " + m, "dim"))
        header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex,
                  "src_ip": icpt.src}          # claim to come from the sender's IP
        self._broadcast_own(header, [sealed.enc_keys, sealed.ciphertext, sealed.signature])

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

    def forge_full(self, index: int):
        """Full-mode forgery: re-send the RSA-broken recording AS the sender.

        The MITM has the real voice (from 'Factor RSA-256 & decrypt'), so it can put
        the genuine content back on the channel - but it must sign with its OWN key,
        so the receiver's signature check still flags it TAMPERED. This shows that
        breaking confidentiality (reading the message) does NOT break authenticity
        (impersonating the sender in full mode)."""
        icpt = self.intercepts[index]
        if icpt.mode != "full":
            raise RuntimeError("full-mode message needed - autokey has no signature to defeat")
        if not icpt.recovered_audio:
            raise RuntimeError("break this full-mode message first (Factor RSA-256 & decrypt) "
                               "so the forgery carries the real recovered audio")
        self.log(f"ACTIVE ATTACK: forging a full-mode message as '{icpt.header.get('from')}' "
                 f"with the RSA-broken audio, signed with the MITM's OWN key", "bad")
        self._send_full_as_sender(icpt, icpt.recovered_audio)
        self.log("  The receiver's pinned key for the sender will not match this signature, "
                 "so it is flagged TAMPERED even though the audio is genuine.", "warn")

    def tamper_full(self, index: int, n_sections: int = 3) -> int:
        """Tamper with an intercepted FULL-mode message so the RECEIVER can hear what
        changed. We take the RSA-broken recording, replace a few sections with a
        bleep tone, re-seal it with the receiver's REAL public key (so it decrypts
        and plays) and sign with the MITM's OWN key (so the signature still fails).
        Unlike flipping ciphertext bytes - which only arrives as undecryptable
        static - this reaches the receiver PLAYABLE: they hear the bleeps over the
        altered sections and see the message marked TAMPERED."""
        icpt = self.intercepts[index]
        if icpt.mode != "full":
            raise RuntimeError("the tamper demo needs a FULL-mode message; autokey carries no "
                               "signature to defeat - use 'Forge AI voice' for autokey.")
        if not icpt.recovered_audio:
            raise RuntimeError("break this full-mode message first (Factor RSA-256 & decrypt) "
                               "so the tamper can edit the real recovered audio")
        bleeped = audio_io.bleep_sections(icpt.recovered_audio, n_sections)
        path = self.dir / f"tampered_{index}.wav"
        path.write_bytes(bleeped)
        self.log(f"ACTIVE ATTACK: replaced {n_sections} section(s) of message "
                 f"{str(icpt.header.get('msg_id'))[:8]} with a bleep and re-sent it as "
                 f"'{icpt.header.get('from')}'. The receiver can play it (hearing the bleeps where "
                 f"it was altered) but the MITM's signature does not match the sender's key, so it "
                 f"is flagged TAMPERED.", "bad")
        self._send_full_as_sender(icpt, bleeped)
        return n_sections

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
        pub = self._fetch_receiver_pubkey()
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
