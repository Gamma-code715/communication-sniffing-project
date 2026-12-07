"""
live_call.py (project v2) - the live, phone-call-style voice channel (UPGRADE_PLAN 3.2, Phase A).

This is ADDED ALONGSIDE the record-then-send message model; it does not replace it. A call streams
small audio frames continuously over the SAME shared voice channel the messages use (UDP 7000),
tagged with a distinct magic (CS4L) so the receiver's existing listener demultiplexes them from the
message chunks (CS4V) - no reassembly, no separate port. Riding the proven channel means the call
reaches the receiver wherever messages do (and needs no extra firewall opening); nothing in the
message path changes.

Crypto follows the SRTP pattern (crypto_layers):
  * At call setup the Sender makes random DES+AES **session keys**, RSA-wraps them with the Receiver's
    public key and signs the block - a **rekey** frame - and **re-sends it every few seconds** with a
    rising `key_epoch` (so a late joiner can still capture the keys - see 3.2.1). Each rekey rolls
    fresh keys, so capturing one epoch never reveals earlier audio.
  * Every audio frame is DES+AES in **CTR** under the current epoch's keys (independently decryptable
    despite loss) and carries a fast per-frame **HMAC**; per-frame RSA signing would be far too slow.

The Receiver verifies each rekey's signature against the sender's **pinned** key (so only the real
sender - or, in Phase B, a MITM that has factored the sender's key - can start an accepted call),
decrypts frames of each epoch, and plays them through a jitter buffer that tolerates loss.

Phase B (MITM live interception) hooks the MITM's own channel the same way (demux by magic) and reuses
open_rekey / decrypt_frame plus the existing factoring / impersonation / voice-profile code.
"""
from __future__ import annotations

import struct
import threading

import audio_io
import crypto_layers as cl
import net
from peer_core import safe_name

REKEY_SECONDS = 3.0           # re-send the (freshly rolled) session keys this often
VERSION = 1
TYPE_AUDIO = 0
TYPE_REKEY = 1
_MAGIC = b"CS4L"
_HEAD = struct.Struct(">4sBBIQ")     # magic, version, type, epoch, seq
_WRAPPED = 2 * cl.RSA_BYTES           # two RSA-256 blocks (DES key + AES key) = 64 B
_SIG = cl.RSA_BYTES                   # raw RSA-256 signature = 32 B


def pack_voice(ftype: int, epoch: int, seq: int, body: bytes) -> bytes:
    return _HEAD.pack(_MAGIC, VERSION, ftype, epoch, seq) + body


def parse_voice(data: bytes):
    """(ftype, epoch, seq, body) or None if this datagram is not one of ours."""
    if len(data) < _HEAD.size or data[:4] != _MAGIC:
        return None
    _, ver, ftype, epoch, seq = _HEAD.unpack(data[:_HEAD.size])
    if ver != VERSION:
        return None
    return ftype, epoch, seq, data[_HEAD.size:]


def pack_rekey_body(wrapped: bytes, signature: bytes, sender_name: str) -> bytes:
    return wrapped + signature + sender_name.encode("utf-8")


def parse_rekey_body(body: bytes):
    """(wrapped, signature, sender_name). Raises ValueError if too short."""
    if len(body) < _WRAPPED + _SIG:
        raise ValueError("rekey body too short")
    return body[:_WRAPPED], body[_WRAPPED:_WRAPPED + _SIG], body[_WRAPPED + _SIG:].decode("utf-8", "ignore")


class CallSender:
    """Streams a live call to one pinned contact: periodic signed rekeys + CTR-encrypted mic frames."""

    def __init__(self, node, contact: str, broadcast_addr: str = "255.255.255.255"):
        self.node = node
        self.contact = safe_name(contact)
        self.receiver_pub = node.contact_public_key(self.contact)
        if self.receiver_pub is None:
            raise RuntimeError(f"no pinned key for '{contact}' - exchange keys before calling")
        entry = node.contacts.get(self.contact, {})
        self._unicast = [entry["ip"]] if entry.get("ip") else []
        self._sender = net.DatagramSender(net.CALL_PORT, broadcast_addr)
        self._mic = audio_io.MicStream(
            self._on_frame, on_error=lambda e: node.log(f"Live-call send error: {e}", "bad"))
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._timer = None
        self.epoch = 0
        self.seq = 0
        self._keys = None            # (des, aes, mac) for the current epoch
        self.running = False

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        self._roll_epoch()           # epoch 1 + first rekey, before any audio
        self._mic.start()
        self._timer = threading.Thread(target=self._rekey_loop, daemon=True)
        self._timer.start()
        self.running = True
        self.node.log(f"Live call started to '{self.contact}' (UDP {net.CALL_PORT}).", "ok")

    def stop(self) -> None:
        self._stop.set()
        self.running = False
        try:
            self._mic.stop()
        except Exception:
            pass
        self._sender.close()
        self.node.log("Live call ended.", "info")

    # -- internals ---------------------------------------------------------
    def _roll_epoch(self) -> None:
        """Fresh session keys for a new epoch. Send the signed rekey FIRST, then make the new keys
        current, so no audio frame for the new epoch goes out before the receiver has been told the
        keys for it. Only the start path and the (single) rekey thread call this, never concurrently."""
        des, aes = cl.new_session_keys()
        mac = cl.derive_mac_key(des, aes)
        epoch = self.epoch + 1
        wrapped, sig = cl.seal_rekey(self.receiver_pub, self.node.private_key, des, aes, epoch)
        body = pack_rekey_body(wrapped, sig, self.node.name)
        self._sender.send(pack_voice(TYPE_REKEY, epoch, 0, body), unicast=self._unicast)
        with self._lock:
            self.epoch, self._keys = epoch, (des, aes, mac)

    def _rekey_loop(self) -> None:
        while not self._stop.wait(REKEY_SECONDS):
            try:
                self._roll_epoch()
            except Exception as exc:
                self.node.log(f"Rekey failed: {exc}", "warn")

    def _on_frame(self, pcm: bytes) -> None:
        with self._lock:
            if self._keys is None:
                return
            des, aes, mac = self._keys
            epoch, seq = self.epoch, self.seq
            self.seq += 1
        frame = cl.encrypt_frame(des, aes, mac, epoch, seq, pcm)
        self._sender.send(pack_voice(TYPE_AUDIO, epoch, seq, frame), unicast=self._unicast)


class CallReceiver:
    """Listens on the live-call channel, verifies + decrypts frames, and plays them with a jitter
    buffer. Keeps the current and previous epoch's keys so frames in flight across a rekey still
    decode. Exposes counters for the GUI."""

    def __init__(self, node, autoplay: bool = True):
        self.node = node
        self.autoplay = autoplay
        self.player = audio_io.JitterPlayer()
        self._keys: dict[int, tuple] = {}     # epoch -> (des, aes, mac); current + previous kept
        self.sender_name = ""
        self.epoch = 0
        self.waiting = 0                      # audio frames seen before their epoch's rekey arrived
        self.bad = 0                          # frames that failed MAC/decrypt
        self._audio_ok = False
        self.decrypt = True                   # False = play the RAW ciphertext (noise) instead of decrypting
        self.encrypted = 0                    # ciphertext frames played while decryption is off (demo)

    @property
    def active(self) -> bool:
        return bool(self._keys)

    def start(self) -> None:
        # Ride the node's EXISTING voice channel (the proven BroadcastListener on port 7000), demuxed by
        # frame magic - so the call reaches the receiver wherever messages do. Hook listening FIRST, then
        # audio output, so a slow/failed audio device can never stop the call being received.
        self.node.channel.on_datagram = self._on_datagram
        if self.autoplay:
            try:
                self.player.start()
                self._audio_ok = True
            except Exception as exc:          # no audio device (e.g. headless): decrypt still runs
                self.node.log(f"Live-call playback unavailable ({exc}); decoding only.", "warn")

    def stop(self) -> None:
        if self.node.channel.on_datagram == self._on_datagram:   # == not is: bound methods aren't identical
            self.node.channel.on_datagram = None
        try:
            self.player.stop()
        except Exception:
            pass

    def status(self) -> dict:
        return {"sender": self.sender_name, "epoch": self.epoch,
                "played": self.player.played, "lost": self.player.lost,
                "waiting": self.waiting, "bad": self.bad,
                "decrypt": self.decrypt, "encrypted": self.encrypted}

    def set_decrypt(self, on: bool) -> None:
        """Switch between playing the DECRYPTED call (on, normal) and the RAW encrypted audio (off) - a
        demo that the live stream is only noise without the session keys. The legitimate receiver can
        flip to decryption at any moment; frames keep arriving and being verified either way."""
        self.decrypt = on

    # -- internals ---------------------------------------------------------
    def _on_datagram(self, data: bytes, src) -> None:
        parsed = parse_voice(data)
        if parsed is None:
            return
        ftype, epoch, seq, body = parsed
        if ftype == TYPE_REKEY:
            self._handle_rekey(epoch, body)
        elif ftype == TYPE_AUDIO:
            self._handle_audio(epoch, seq, body)

    def _handle_rekey(self, epoch: int, body: bytes) -> None:
        try:
            wrapped, sig, name = parse_rekey_body(body)
        except ValueError:
            return
        sender_pub = self.node.contact_public_key(name)
        if sender_pub is None:
            self.node.log(f"Live call from unpinned '{name}' ignored (exchange keys first).", "warn")
            return
        try:
            des, aes, mac = cl.open_rekey(self.node.private_key, sender_pub, wrapped, sig, epoch)
        except ValueError as exc:
            self.node.log(f"Rejected a live-call rekey from '{name}': {exc}", "bad")
            return
        self._keys[epoch] = (des, aes, mac)
        while len(self._keys) > 2:               # keep the two most-recently-RECEIVED epochs, not the
            self._keys.pop(next(iter(self._keys)))   # two highest-numbered: a new call resets epoch to 1
        name_safe = safe_name(name)
        new_call = name_safe != self.sender_name or epoch < self.epoch   # epoch reset => a fresh call
        self.sender_name, self.epoch = name_safe, epoch
        if new_call:
            self.player.reset()          # a new call restarts seq at 0; re-anchor or its audio is dropped
            self.node.log(f"LIVE call from '{name}' - rekey epoch {epoch} VERIFIED.", "ok")

    def _handle_audio(self, epoch: int, seq: int, frame: bytes) -> None:
        if not self.decrypt:                     # demo: play the raw ciphertext (noise), no keys needed
            body_ct = frame[8:-16]               # between the 8-byte nonce and the 16-byte MAC
            if len(body_ct) == audio_io.FRAME_BYTES:
                self.encrypted += 1
                self.player.push(seq, body_ct)
            return
        keys = self._keys.get(epoch)
        if keys is None:
            self.waiting += 1                    # joined before this epoch's rekey (3.2.1)
            return
        try:
            pcm = cl.decrypt_frame(keys[0], keys[1], keys[2], epoch, seq, frame)
        except ValueError:
            self.bad += 1
            return
        self.player.push(seq, pcm)
