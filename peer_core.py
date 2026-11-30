"""
peer_core.py (project v2) - logic of one voice-messaging laptop (no GUI).

The voice message travels over a UDP BROADCAST channel (net.BroadcastListener):
the sender broadcasts onto the hotspot and the receiver AND the MITM both pick
it up just by listening. The MITM is not a hop in the route.

Two sending modes:
  * FULL   - DES + AES + RSA-256(keys) + a sender signature. Needs the receiver's
             public key, exchanged once over TCP and pinned (the trusted channel).
             A forged or tampered message fails the signature check.
  * AUTOKEY- the weak "simple cipher" mode. A shared typed passphrase (the
             keyword) encrypts the recording with the autokey cipher. NO key
             exchange and NO signature, so the receiver cannot tell a genuine
             message from one the MITM cracked and re-sent (see autokey.py).
"""

from __future__ import annotations

import json
import re
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from Crypto.PublicKey import RSA

import autokey
import crypto_layers as cl
import net
from audio_io import wav_info

STATUS_VERIFIED = "VERIFIED"
STATUS_TAMPERED = "TAMPERED"
STATUS_REPLAY = "REPLAY"
STATUS_UNKNOWN = "UNKNOWN SENDER"
STATUS_UNVERIFIED = "UNVERIFIED"   # autokey mode: no signature to check
STATUS_OTHER = "OTHER RECIPIENT"   # genuine signed message addressed to someone else
SEEN_CAP = 10000                   # most-recent message ids kept for replay detection


def safe_name(name: str) -> str:
    return (re.sub(r"[^A-Za-z0-9_-]", "_", str(name).strip()) or "peer")[:32]


class KeyMismatchError(Exception):
    pass


@dataclass
class ReceivedMessage:
    msg_id: str
    sender: str
    status: str
    signature_ok: bool
    audio: bytes | None
    error: str | None
    detail: str
    received_at: str
    from_addr: str
    digest_hex: str
    ciphertext_size: int
    duration: float | None = None
    saved_path: str | None = None
    original_digest: str = ""   # SHA-256 the sender signed, as stated in the header


class PeerNode:
    def __init__(self, name: str, port: int = net.DEFAULT_PEER_PORT,
                 data_root: str | Path = cl.DATA_HOME, log=None, on_message=None, on_contacts=None,
                 approve_contact=None, channel_port: int = net.BROADCAST_PORT,
                 broadcast_addr: str = "255.255.255.255"):
        self.name = safe_name(name)
        self.dir = Path(data_root) / self.name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log = log or (lambda msg, level="info": print(f"[{self.name}] {msg}"))
        self.on_message = on_message or (lambda msg: None)
        self.on_contacts = on_contacts or (lambda: None)
        # approve_contact(name, ip, fingerprint) -> bool: asked before pinning a NEW
        # sender's key, so an attacker cannot quietly register under someone's name.
        self.approve_contact = approve_contact or (lambda name, ip, fp: True)
        self.broadcast_addr = broadcast_addr
        self.autokey_key: bytes | None = None   # shared passphrase for autokey mode

        self.private_key = cl.load_or_create_identity(self.dir / "private_key.pem")
        self.public_key = self.private_key.publickey()
        self.contacts_path = self.dir / "contacts.json"
        self.contacts = self._load_contacts()
        # Saved to disk so a replay is still caught after the receiver restarts.
        self.seen_path = self.dir / "seen_ids.txt"
        order = self.seen_path.read_text().split() if self.seen_path.exists() else []
        self._seen_order = order[-SEEN_CAP:]          # bounded; oldest ids drop off
        self.seen_ids: set[str] = set(self._seen_order)
        self.inbox: list[ReceivedMessage] = []
        self._lock = threading.Lock()
        self.server = net.FrameServer(
            port, self._handle,
            on_error=lambda exc: self.log(f"Connection error: {exc}", "warn"))
        self.channel = net.BroadcastListener(
            channel_port, self._on_broadcast,
            on_error=lambda exc: self.log(f"Channel error: {exc}", "warn"))

    # ------------------------------------------------------------------ basics
    @property
    def port(self) -> int:
        return self.server.port

    @property
    def fingerprint(self) -> str:
        return cl.fingerprint(self.public_key)

    def start(self) -> None:
        """Receiver side: TCP server for key exchange + the broadcast channel."""
        self.server.start()
        self.channel.start()
        self.log(f"Listening on TCP {self.port} (key exchange) and UDP "
                 f"{self.channel.port} (voice channel)  IPs: {', '.join(net.all_ipv4())}", "ok")

    def stop(self) -> None:
        self.server.stop()
        self.channel.stop()

    # ---------------------------------------------------------------- contacts
    def _load_contacts(self) -> dict:
        """Load pinned keys, dropping any that are not the current RSA size.

        A pin left by project v1 (RSA-2048) would make full mode wrap the keys
        into the wrong-sized blocks ('key blob is not two RSA-256 blocks') and
        would block a fresh exchange with a KeyMismatchError. Dropping stale pins
        makes the store self-heal: the user just re-runs 'Exchange keys'."""
        if not self.contacts_path.exists():
            return {}
        raw = json.loads(self.contacts_path.read_text())
        kept, dropped = {}, []
        for name, c in raw.items():
            try:
                if RSA.import_key(c["pem"]).n.bit_length() == cl.RSA_BITS:
                    kept[name] = c
                else:
                    dropped.append(name)
            except (ValueError, KeyError, TypeError):
                dropped.append(name)
        if dropped:
            tmp = self.contacts_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(kept, indent=2))
            tmp.replace(self.contacts_path)
            self.log(f"Dropped {len(dropped)} stale (non-RSA-256) pinned key(s): "
                     f"{', '.join(dropped)}. Re-exchange keys with them.", "warn")
        return kept

    def _save_contacts(self) -> None:
        # Write a temp file, then swap it in: a crash mid-write cannot leave a broken file.
        tmp = self.contacts_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.contacts, indent=2))
        tmp.replace(self.contacts_path)

    def contact_public_key(self, name: str):
        c = self.contacts.get(safe_name(name))
        return RSA.import_key(c["pem"]) if c else None

    def pin_contact(self, name: str, pem: bytes, ip: str, port: int) -> str:
        name = safe_name(name)
        key = RSA.import_key(pem)
        fp = cl.fingerprint(key)
        with self._lock:
            old = self.contacts.get(name)
            if old and old["fingerprint"] != fp:
                raise KeyMismatchError(
                    f"'{name}' presented a DIFFERENT public key ({fp}) than the pinned one "
                    f"({old['fingerprint']}). Refusing - possible key-substitution attack. "
                    f"Use 'Forget' only if {name} really generated a new key.")
            self.contacts[name] = {"pem": key.export_key().decode(), "fingerprint": fp,
                                   "ip": ip, "port": int(port)}
            self._save_contacts()
        self.on_contacts()
        return fp

    def forget_contact(self, name: str) -> None:
        with self._lock:
            self.contacts.pop(safe_name(name), None)
            self._save_contacts()

    def exchange_keys(self, ip: str, port: int):
        """Direct (trusted) public-key exchange with another peer."""
        self.log(f"Exchanging public keys directly with {ip}:{port} ...", "step")
        header = {"type": "key_exchange", "name": self.name, "port": self.port}
        # 90 s read timeout: the receiver's user has to look at the fingerprint and click Yes.
        # 30 s CONNECT timeout: generous enough for the SYN retransmits a lossy phone hotspot
        # needs (an 8 s connect once made key exchange "time out" there), but an unreachable
        # receiver now fails in ~30 s with the hint below instead of hanging the full 90 s.
        try:
            resp, parts = net.request(ip, port, header, [self.public_key.export_key()],
                                      timeout=90, connect_timeout=30)
        except OSError as exc:
            raise RuntimeError(
                f"Could not reach the receiver at {ip}:{port} ({type(exc).__name__}). Check that "
                f"both laptops are on the SAME Wi-Fi (not a guest / client-isolated network), the "
                f"receiver app is running, and ALLOW_FIREWALL.bat was run as administrator on the "
                f"receiver.") from exc
        if resp.get("type") != "pubkey" or not parts:
            raise RuntimeError(resp.get("detail", f"unexpected reply {resp.get('type')}"))
        name = safe_name(resp["name"])
        fp = self.pin_contact(name, parts[0], ip, port)
        self.log(f"Pinned '{name}' at {ip}:{port}  fingerprint {fp}", "ok")
        return name, fp

    # ------------------------------------------------------------------ sending
    def broadcast_voice_full(self, contact: str, audio: bytes, on_progress=None):
        """FULL mode: DES+AES+RSA-256+signature, then broadcast on the channel."""
        contact = safe_name(contact)
        c = self.contacts.get(contact)
        if not c:
            raise RuntimeError(f"no pinned key for '{contact}' - exchange keys first")
        receiver_pub = RSA.import_key(c["pem"])
        meta = {"from": self.name, "to": contact, "msg_id": uuid.uuid4().hex,
                "timestamp": datetime.now().isoformat(timespec="seconds")}
        self.log(f"Sealing voice message {meta['msg_id'][:8]} for '{contact}' (full mode) ...", "step")
        sealed = cl.seal(audio, meta, receiver_pub, self.private_key, log=self.log)
        header = {"type": "voice", "mode": "full", **meta, "digest": sealed.digest_hex}
        unicast = [c["ip"]] if c.get("ip") else []        # also send straight to the pinned receiver
        mid, n, size = net.broadcast_frame(header, [sealed.enc_keys, sealed.ciphertext, sealed.signature],
                                           port=self.channel.port, addr=self.broadcast_addr, unicast=unicast,
                                           on_progress=on_progress)
        extra = f" + unicast to {c['ip']}" if unicast else ""
        self.log(f"Broadcast {size:,} B in {n} packets on UDP {self.channel.port} "
                 f"to {self.broadcast_addr}{extra} (broadcast for the MITM; unicast so it "
                 f"arrives even if the network blocks broadcast)", "step")
        return sealed

    def broadcast_voice_autokey(self, to_name: str, audio: bytes, keyword: bytes, dest_ip: str = "",
                                on_progress=None):
        """AUTOKEY mode: one weak cipher, no keys, no signature."""
        if not keyword:
            raise RuntimeError("type a shared keyword first")
        meta = {"from": self.name, "to": safe_name(to_name), "msg_id": uuid.uuid4().hex,
                "timestamp": datetime.now().isoformat(timespec="seconds")}
        self.log(f"Encrypting message {meta['msg_id'][:8]} with the autokey cipher "
                 f"(keyword {len(keyword)} bytes, no signature) ...", "step")
        ciphertext = autokey.autokey_encrypt(keyword, audio)
        header = {"type": "voice_autokey", "mode": "autokey", **meta}
        # Autokey has no key exchange, so take the receiver's IP from the field;
        # fall back to a pinned IP if this name was key-exchanged before. Unicast
        # there so it also arrives on networks that block broadcast.
        c = self.contacts.get(safe_name(to_name))
        target = dest_ip or (c["ip"] if c and c.get("ip") else "")
        unicast = [target] if target else []
        mid, n, size = net.broadcast_frame(header, [ciphertext],
                                           port=self.channel.port, addr=self.broadcast_addr, unicast=unicast,
                                           on_progress=on_progress)
        extra = f" + unicast to {target}" if target else ""
        self.log(f"Broadcast {size:,} B in {n} packets{extra} - the MITM can crack this by "
                 f"cryptanalysis of the WAV header", "warn")
        return ciphertext

    # ---------------------------------------------------------------- receiving
    def _handle(self, header: dict, parts: list, addr):
        """TCP control plane: only the one-time key exchange (full mode)."""
        kind = header.get("type")
        if kind == "pubkey_request":   # public keys are public: anyone may ask
            return ({"type": "pubkey", "name": self.name, "fingerprint": self.fingerprint},
                    [self.public_key.export_key()])
        if kind == "key_exchange":
            name = safe_name(header.get("name", "?"))
            new_fp = cl.fingerprint(RSA.import_key(parts[0]))
            old = self.contacts.get(name)
            if not old and not self.approve_contact(name, addr[0], new_fp):
                self.log(f"Key exchange from {addr[0]} as '{name}' REJECTED by the user", "bad")
                return {"type": "error", "detail": f"'{self.name}' rejected the key exchange"}, []
            fp = self.pin_contact(name, parts[0], addr[0], int(header.get("port", net.DEFAULT_PEER_PORT)))
            self.log(f"Key exchange from {addr[0]}: pinned '{name}' fingerprint {fp}", "ok")
            return ({"type": "pubkey", "name": self.name, "fingerprint": self.fingerprint},
                    [self.public_key.export_key()])
        return {"type": "error", "detail": f"unknown frame type {kind!r}"}, []

    def _on_broadcast(self, header: dict, parts: list, addr):
        """Voice channel: a frame picked up off the shared broadcast."""
        kind = header.get("type")
        if kind == "voice":
            self._receive_voice(header, parts, addr)
        elif kind == "voice_autokey":
            self._receive_autokey(header, parts, addr)

    def _save_received(self, audio, sender, status, msg_id):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = self.dir / "received" / f"{stamp}_{safe_name(msg_id)[:8]}_{sender}_{status.replace(' ', '_')}.wav"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(audio)
        return str(path)

    def _remember(self, msg_id: str) -> None:
        """Record a message id so a later copy is caught as a REPLAY. Bounded to
        the most recent SEEN_CAP ids, so neither the set nor the file grows
        without limit. The caller holds self._lock."""
        self.seen_ids.add(msg_id)
        self._seen_order.append(msg_id)
        if len(self._seen_order) > SEEN_CAP:
            self._seen_order = self._seen_order[-SEEN_CAP:]
            self.seen_ids = set(self._seen_order)
            tmp = self.seen_path.with_suffix(".tmp")      # rewrite capped, crash-safe
            tmp.write_text("\n".join(self._seen_order) + "\n")
            tmp.replace(self.seen_path)
        else:
            with self.seen_path.open("a") as f:
                f.write(msg_id + "\n")

    def _receive_autokey(self, header: dict, parts: list, addr) -> ReceivedMessage:
        sender = safe_name(header.get("from", "?"))
        msg_id = str(header.get("msg_id"))
        # a frame may claim a source IP (src_ip); autokey has no way to check it
        claimed = str(header.get("src_ip") or addr[0])
        self.log(f"Incoming AUTOKEY message {msg_id[:8]} claiming to be from '{sender}' "
                 f"({len(parts[0]):,} B, from {claimed})", "step")
        audio, error = None, None
        if not self.autokey_key:
            error = "no shared keyword is set"
        else:
            try:
                audio = autokey.autokey_decrypt(self.autokey_key, parts[0])
                wav_info(audio)                 # raises if not a valid WAV
            except Exception as exc:
                audio, error = None, f"autokey decryption failed: {exc}"

        with self._lock:
            replay = msg_id in self.seen_ids
            if not replay and audio:
                self._remember(msg_id)
        if error:
            status = STATUS_TAMPERED
            detail = f"Could not read this autokey message: {error}."
        elif replay:
            status = STATUS_REPLAY
            detail = f"Autokey message {msg_id[:8]} was already received once: a REPLAY."
        else:
            status = STATUS_UNVERIFIED
            detail = ("Autokey mode has NO signature: this plays, but the receiver cannot "
                      "prove it really came from the named sender. Anyone who knows or "
                      "cracked the keyword could have sent it.")
        duration = wav_info(audio)["seconds"] if audio else None
        saved = self._save_received(audio, sender, status, msg_id) if audio else None
        msg = ReceivedMessage(msg_id, sender, status, False, audio, error, detail,
                              datetime.now().strftime("%H:%M:%S"), claimed, "",
                              len(parts[0]), duration, saved)
        self.inbox.append(msg)
        self.log(f"Result: {status} - {detail}", "warn" if status == STATUS_UNVERIFIED else "bad")
        self.on_message(msg)
        return msg

    def _receive_voice(self, header: dict, parts: list, addr) -> ReceivedMessage:
        if len(parts) != 3:
            raise ValueError("malformed voice frame")
        sender = safe_name(header.get("from", "?"))
        msg_id = str(header.get("msg_id"))
        claimed = str(header.get("src_ip") or addr[0])   # claimed source IP (signature still gates trust)
        self.log(f"Incoming voice message {msg_id[:8]} claiming to be from '{sender}' "
                 f"({len(parts[1]):,} B ciphertext, arrived from {claimed})", "step")

        sealed = cl.SealedMessage({k: header.get(k) for k in cl.SIGNED_FIELDS},
                                  parts[0], parts[1], parts[2])
        sender_pub = self.contact_public_key(sender)
        res = cl.open_sealed(sealed, self.private_key, sender_pub, log=self.log)

        with self._lock:
            if sender_pub is None:
                status = STATUS_UNKNOWN
                detail = (f"No pinned public key for '{sender}', so the origin and "
                          f"integrity of this message CANNOT be verified.")
            elif not res.signature_ok:
                status = STATUS_TAMPERED
                detail = (f"Digital signature check FAILED: this message was modified in "
                          f"transit or was not created by '{sender}'. Do not trust it.")
            elif header.get("to") != self.name:
                status = STATUS_OTHER
                detail = (f"Genuine, signed message from '{sender}', but addressed to "
                          f"'{header.get('to')}', not you - so it is ignored, not a threat.")
            elif res.error:
                status = STATUS_TAMPERED
                detail = (f"Signature is from '{sender}', but the message could not be "
                          f"decrypted: it was damaged in transit. Do not trust it.")
            elif msg_id in self.seen_ids:
                status = STATUS_REPLAY
                detail = (f"Signature is valid but message {msg_id[:8]} was already "
                          f"received once: this is a REPLAY of an old message.")
            else:
                status = STATUS_VERIFIED
                detail = f"Authentic and unmodified message from '{sender}'."
                self._remember(msg_id)
        if res.error:
            detail += f" Decryption error: {res.error}."

        duration = saved = None
        if res.audio:
            try:
                duration = wav_info(res.audio)["seconds"]
            except Exception:
                detail += " Decrypted data is not a valid WAV."
            saved = self._save_received(res.audio, sender, status, msg_id)

        msg = ReceivedMessage(msg_id, sender, status, res.signature_ok, res.audio, res.error,
                              detail, datetime.now().strftime("%H:%M:%S"), claimed,
                              res.digest_hex, len(parts[1]), duration, saved,
                              str(header.get("digest", "")))
        if msg.original_digest and msg.original_digest != msg.digest_hex:
            self.log(f"Original digest : {msg.original_digest}", "bad")
            self.log(f"Arrived digest  : {msg.digest_hex}  (DIFFERENT)", "bad")
        self.inbox.append(msg)
        self.log(f"Result: {status} - {detail}", "ok" if status == STATUS_VERIFIED else "bad")
        self.on_message(msg)
        return msg
