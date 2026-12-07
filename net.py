"""
net.py (project v2) - framing, a TCP server, and a UDP BROADCAST channel.

Every logical frame is the same bytes:
    [4-byte big-endian header length][JSON header][part 1][part 2]...
The header carries "sizes": [len(part 1), len(part 2), ...].

The JSON header is PLAINTEXT on purpose - it plays the role of an IP header
(who it is from). All secret content is inside the binary parts.

Two transports use that frame:
  * TCP (FrameServer / request): point-to-point, used for the one-time RSA key
    exchange in full mode.
  * UDP broadcast (broadcast_frame / BroadcastListener): the voice message is
    broadcast onto the hotspot, so the receiver AND the MITM both pick it up
    just by listening on the shared channel - the MITM is not a hop in the
    route. A frame is split into small datagrams and reassembled by message id.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import threading
import time
import uuid

DEFAULT_PEER_PORT = 5001       # TCP, receiver's key-exchange port
BROADCAST_PORT = 7000          # UDP, the shared voice channel: MESSAGES (CS4V) and LIVE-CALL (CS4L)
CALL_PORT = BROADCAST_PORT     # live-call frames ride the SAME proven channel, demuxed by magic

MAX_HEADER = 1 << 20          # 1 MB
MAX_TOTAL = 512 << 20         # 512 MB

_BC_MAGIC = b"CS4V"
_CALL_MAGIC = b"CS4L"         # live-call frame magic (live_call._MAGIC); demuxed off the same channel
_BC_PREFIX = struct.Struct(">4s16sII")   # magic, msg_id, n_chunks, index
BC_CHUNK = 1400               # fits one Wi-Fi frame, so no IP fragmentation
BC_BURST = 64                 # chunks sent back-to-back before a pacing pause (~90 KB)
_BC_STALE = 20.0              # drop half-received messages after this many seconds
JAM_TAG = b"CS4!JAMv"        # marks a MITM jam chunk, so the MITM skips its own noise


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 1 << 20))
        if not chunk:
            raise ConnectionError("connection closed by the other side")
        buf += chunk
    return bytes(buf)


def send_frame(sock, header: dict, parts=()) -> None:
    parts = [bytes(p) for p in parts]
    header = dict(header)
    header["sizes"] = [len(p) for p in parts]
    hb = json.dumps(header).encode()
    sock.sendall(struct.pack(">I", len(hb)) + hb)
    for p in parts:
        sock.sendall(p)


def recv_frame(sock):
    (hlen,) = struct.unpack(">I", _recv_exact(sock, 4))
    if hlen > MAX_HEADER:
        raise ValueError("header too large")
    header = json.loads(_recv_exact(sock, hlen))
    sizes = header.get("sizes", [])
    if not isinstance(sizes, list) or any((not isinstance(s, int)) or s < 0 for s in sizes) \
            or sum(sizes) > MAX_TOTAL:
        raise ValueError("invalid frame sizes")
    return header, [_recv_exact(sock, s) for s in sizes]


def request(host: str, port: int, header: dict, parts=(), timeout: float = 120.0,
            connect_timeout: float | None = None):
    """Open a connection, send one frame, return the single reply frame.
    `connect_timeout` bounds the TCP connect alone, so an unreachable peer fails in about
    that long instead of after the full `timeout`; `timeout` then bounds the reply, which
    may be slow (a human clicking Yes). The subnet scan passes its own small timeout."""
    with socket.create_connection((host, int(port)), timeout=connect_timeout or timeout) as s:
        s.settimeout(timeout)
        send_frame(s, header, parts)
        return recv_frame(s)


# ---------------------------------------------------------------------------
# UDP broadcast channel
# ---------------------------------------------------------------------------
def frame_bytes(header: dict, parts=()) -> bytes:
    parts = [bytes(p) for p in parts]
    header = dict(header)
    header["sizes"] = [len(p) for p in parts]
    hb = json.dumps(header).encode()
    return struct.pack(">I", len(hb)) + hb + b"".join(parts)


def pack_chunk(mid: bytes, n_chunks: int, index: int, payload: bytes) -> bytes:
    """One broadcast datagram: the CS4V prefix (magic, msg id, count, index) + payload."""
    return _BC_PREFIX.pack(_BC_MAGIC, mid, n_chunks, index) + payload


def parse_frame_bytes(blob: bytes):
    (hlen,) = struct.unpack(">I", blob[:4])
    if hlen > MAX_HEADER or 4 + hlen > len(blob):
        raise ValueError("bad frame header length")
    header = json.loads(blob[4:4 + hlen])
    sizes = header.get("sizes", [])
    if not isinstance(sizes, list) or any((not isinstance(s, int)) or s < 0 for s in sizes):
        raise ValueError("invalid frame sizes")
    off, parts = 4 + hlen, []
    for s in sizes:
        parts.append(blob[off:off + s])
        off += s
    return header, parts


def _bcast_targets(extra_addr: str = "") -> list[tuple[str, str]]:
    """(source_ip, destination) pairs that cover EVERY real adapter.

    A single sendto("255.255.255.255") goes out only one interface, so on a
    laptop that also has a VirtualBox / VPN / Hyper-V adapter the real Wi-Fi may
    not be the one chosen, and the other laptops never hear the message. Instead
    we bind a socket to each real IPv4 and send to that subnet's directed
    broadcast (x.x.x.255, assuming the usual /24): binding the source forces the
    datagram out of that specific adapter. `extra_addr` (255.255.255.255, or a
    loopback address in tests) is also sent, from the default adapter."""
    targets: list[tuple[str, str]] = []
    for ip in all_ipv4():
        if ip.startswith("127.") or ip.count(".") != 3:
            continue
        targets.append((ip, ip.rsplit(".", 1)[0] + ".255"))
    if extra_addr:
        targets.append(("", extra_addr))
    if not targets:
        targets.append(("", "255.255.255.255"))
    seen, out = set(), []                                   # de-duplicate, keep order
    for t in targets:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _bcast_socket(src_ip: str):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    except OSError:
        pass
    if src_ip:
        try:
            s.bind((src_ip, 0))                             # pin the egress interface
        except OSError:
            pass
    return s


def _sendto_retry(sock, pkt: bytes, dst: str, port: int, tries: int = 20) -> None:
    """Send one datagram, retrying on a full send buffer instead of dropping it. A fast
    burst (a 60 s voice message is ~700 chunks) overflows the UDP send buffer on a slow link
    like Wi-Fi; the old code swallowed that OSError and silently lost the chunk, so a long
    message never reassembled. Retrying is backpressure - it paces the send to the link."""
    for _ in range(tries):
        try:
            sock.sendto(pkt, (dst, int(port)))
            return
        except OSError as exc:
            if exc.errno not in (10035, 10055) and getattr(exc, "winerror", None) not in (10035, 10055):
                return             # WSAEWOULDBLOCK / WSAENOBUFS = full buffer (retry); else give up
            time.sleep(0.002)      # buffer full: let it drain, then retry


def broadcast_frame(header: dict, parts=(), port: int = BROADCAST_PORT,
                    addr: str = "255.255.255.255", chunk_size: int = BC_CHUNK,
                    gap: float = 0.001, mid: bytes | None = None, unicast=(),
                    on_progress=None):
    """Split one frame into datagrams and send them out every interface.
    Returns (msg_id, n_chunks, bytes). Pass `mid` to choose the datagram id up
    front (the MITM needs it before sending).

    `unicast` is a list of IPs each chunk is ALSO sent to directly, on the same
    `port`. Many real networks (phone hotspots, university / enterprise Wi-Fi)
    forward unicast between clients but drop broadcast, so a broadcast-only voice
    message never arrives even though the TCP key exchange worked. Unicasting to
    the receiver's pinned IP makes full mode deliver wherever TCP does."""
    blob = frame_bytes(header, parts)
    mid = mid or uuid.uuid4().bytes
    chunks = [blob[i:i + chunk_size] for i in range(0, len(blob), chunk_size)] or [b""]
    socks = [(_bcast_socket(src), dst) for src, dst in _bcast_targets(addr)]
    uni = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) if unicast else None
    if uni is not None:
        try:
            uni.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)   # absorb the burst
        except OSError:
            pass
    try:
        for i, c in enumerate(chunks):
            pkt = pack_chunk(mid, len(chunks), i, c)
            for s, dst in socks:
                _sendto_retry(s, pkt, dst, port)
            for ip in unicast:
                for _ in range(2):          # send the direct copy twice: cheap loss protection
                    _sendto_retry(uni, pkt, ip, port)
            # Pace once per burst, not per chunk. A sub-millisecond per-chunk sleep
            # is rounded up to the OS timer tick (~15 ms on Windows), which turned a
            # 1-minute (~4000-chunk) message into a ~60 s send - and the receiver's
            # 20 s reassembly timer then dropped it, so it "never arrived". A ~90 KB
            # burst stays well under the sockets' buffers.
            # shortcut: broadcast chunks go out once (unicast twice), so if a 90 KB burst
            # overflows a stalled receiver a broadcast-only chunk is lost with no retransmit
            # and the MITM's sniff of that message fails; lower BC_BURST if that shows up.
            if gap and (i + 1) % BC_BURST == 0:
                time.sleep(gap)
            if on_progress and ((i + 1) % BC_BURST == 0 or i + 1 == len(chunks)):
                try:
                    on_progress(i + 1, len(chunks))      # UI only; never let it break the send
                except Exception:
                    pass
    finally:
        for s, _ in socks:
            s.close()
        if uni:
            uni.close()
    return mid.hex(), len(chunks), len(blob)


def flood_garbage(mid: bytes, n_chunks: int, port: int = BROADCAST_PORT,
                  addr: str = "255.255.255.255", rounds: int = 8, payload: int = 200,
                  gap: float = 0.003) -> None:
    """Broadcast random chunks that reuse an in-flight message's id, so a receiver
    reassembling that id gets corrupted bytes. This is the MITM's channel 'jam':
    it cannot stop a broadcast packet, but it can poison the reassembly. Each
    garbage chunk starts with JAM_TAG so the MITM can skip its own noise and still
    capture the real message. Sent out every interface, like broadcast_frame."""
    socks = [(_bcast_socket(src), dst) for src, dst in _bcast_targets(addr)]
    try:
        for _ in range(rounds):
            for i in range(n_chunks):
                pkt = pack_chunk(mid, n_chunks, i, JAM_TAG + os.urandom(payload))
                for s, dst in socks:
                    try:
                        s.sendto(pkt, (dst, int(port)))
                    except OSError:
                        pass
            time.sleep(gap)
    finally:
        for s, _ in socks:
            s.close()


class BroadcastListener:
    """Listens on the shared UDP channel and reassembles frames.
    handler(header, parts, addr) is called once per complete message.
    on_chunk(mid, n, index, payload, addr) sees every datagram before reassembly;
    if it returns True the chunk is dropped (used by the MITM to jam)."""

    def __init__(self, port: int = BROADCAST_PORT, handler=None, on_error=None, addr: str = "",
                 on_chunk=None, on_progress=None, on_datagram=None):
        self.addr, self.port = addr, int(port)
        self.handler = handler or (lambda h, p, a: None)
        self.on_error = on_error or (lambda exc: None)
        self.on_chunk = on_chunk
        self.on_progress = on_progress    # on_progress(mid, received, total): UI reassembly meter
        self.on_datagram = on_datagram    # live-call (CS4L) datagrams: delivered raw, no reassembly
        self._sock = None
        self._running = False
        self._partial: dict[bytes, dict] = {}
        self._partial_lock = threading.Lock()   # _partial is written from the socket loop AND inject()
        self._since_sweep = 0            # packets seen since the last stale sweep

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        except OSError:
            pass
        sock.bind((self.addr, self.port))
        sock.settimeout(0.5)
        self.port = sock.getsockname()[1]
        self._sock, self._running = sock, True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _loop(self) -> None:
        while self._running and self._sock is not None:
            try:
                data, src = self._sock.recvfrom(65535)
            except socket.timeout:
                self._drop_stale()
                continue
            except OSError:
                break
            try:
                self._take(data, src)
            except Exception as exc:
                self.on_error(exc)

    def inject(self, data: bytes, src) -> None:
        """Feed a datagram captured off the wire (by the ARP-spoof sniffer) into the same
        reassembly path as the socket loop, so the MITM intercepts it identically."""
        try:
            self._take(data, src)
        except Exception as exc:
            self.on_error(exc)

    def _take(self, data: bytes, src) -> None:
        # Age out half-received messages by packet count too, not only on the
        # 0.5 s socket timeout: a gapless flood would otherwise never trigger a
        # timeout and the partial-message store could grow.
        self._since_sweep += 1
        if self._since_sweep >= 512:
            self._since_sweep = 0
            self._drop_stale()
        if self.on_datagram is not None and data[:4] == _CALL_MAGIC:
            self.on_datagram(data, src)      # a live-call frame: self-contained, no reassembly
            return
        if len(data) < _BC_PREFIX.size or data[:4] != _BC_MAGIC:
            return
        _, mid, n, index = _BC_PREFIX.unpack(data[:_BC_PREFIX.size])
        payload = data[_BC_PREFIX.size:]
        if not 0 <= index < n or n * BC_CHUNK > MAX_TOTAL:
            return
        if self.on_chunk and self.on_chunk(mid, n, index, payload, src):
            return                                       # consumer handled it (e.g. jamming)
        with self._partial_lock:         # _partial is shared with inject() running on another thread
            slot = self._partial.setdefault(mid, {"n": n, "chunks": {}, "t": time.time()})
            if index not in slot["chunks"]:
                slot["t"] = time.time()      # refresh on real progress so a slow sender isn't reaped;
            slot["chunks"][index] = payload  # a repeated index (duplicate/jam) must not pin the slot open
            got = len(slot["chunks"])
            blob = b"".join(slot["chunks"][i] for i in range(n)) if got == n else None
            if blob is not None:
                self._partial.pop(mid, None)
        if self.on_progress and (got % 32 == 0 or got == n):
            try:
                self.on_progress(mid, got, n)   # UI only
            except Exception:
                pass
        if blob is not None:                 # reassembled: parse + deliver OUTSIDE the lock
            header, parts = parse_frame_bytes(blob)
            self.handler(header, parts, src)

    def _drop_stale(self) -> None:
        now = time.time()
        with self._partial_lock:         # iterate + pop under the lock; inject() mutates _partial too
            stale = [m for m, s in self._partial.items() if now - s["t"] > _BC_STALE]
            for mid in stale:
                self._partial.pop(mid, None)


# ---------------------------------------------------------------------------
# Live-call transport: one self-contained UDP datagram per frame, no reassembly.
# Separate port from the message channel so the message path is untouched.
# ---------------------------------------------------------------------------
class DatagramSender:
    """Holds UDP sockets open for a live call and sends one datagram per frame - broadcast on every
    interface plus unicast to the peer(s), since hotspots forward unicast but often drop broadcast.
    Reused across frames so a ~33 fps stream never reopens sockets."""

    def __init__(self, port: int = CALL_PORT, addr: str = "255.255.255.255"):
        self.port = int(port)
        self._socks = [(_bcast_socket(src), dst) for src, dst in _bcast_targets(addr)]
        self._uni = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._uni.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        except OSError:
            pass

    def send(self, payload: bytes, unicast=()) -> None:
        for s, dst in self._socks:
            try:
                s.sendto(payload, (dst, self.port))
            except OSError:
                pass
        for ip in unicast:
            try:
                self._uni.sendto(payload, (ip, self.port))
            except OSError:
                pass

    def close(self) -> None:
        for s, _ in self._socks:
            try:
                s.close()
            except OSError:
                pass
        try:
            self._uni.close()
        except OSError:
            pass


def send_datagram(payload: bytes, port: int = CALL_PORT, addr: str = "255.255.255.255",
                  unicast=()) -> None:
    """One-shot datagram send (opens, sends, closes). For infrequent sends and tests; a live call
    uses a persistent DatagramSender instead."""
    s = DatagramSender(port, addr)
    try:
        s.send(payload, unicast)
    finally:
        s.close()


class DatagramListener:
    """Listens on the live-call UDP port and hands each datagram raw to on_datagram(payload, addr).
    No reassembly and no stale-sweep: live frames are self-contained and loss is expected (the jitter
    buffer copes). Mirrors BroadcastListener's socket setup."""

    def __init__(self, port: int = CALL_PORT, on_datagram=None, on_error=None, addr: str = ""):
        self.addr, self.port = addr, int(port)
        self.on_datagram = on_datagram or (lambda payload, a: None)
        self.on_error = on_error or (lambda exc: None)
        self._sock = None
        self._running = False

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        except OSError:
            pass
        sock.bind((self.addr, self.port))
        sock.settimeout(0.5)
        self.port = sock.getsockname()[1]
        self._sock, self._running = sock, True
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _loop(self) -> None:
        while self._running and self._sock is not None:
            try:
                data, src = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.on_datagram(data, src)
            except Exception as exc:
                self.on_error(exc)

    def inject(self, data: bytes, src) -> None:
        """Feed a datagram captured off the wire (Phase B: the ARP-spoof sniffer) into the same path."""
        try:
            self.on_datagram(data, src)
        except Exception as exc:
            self.on_error(exc)


def primary_ip() -> str:
    """The LAN IP other laptops should use to reach this one."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))      # UDP connect sends no packets
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def all_ipv4() -> list[str]:
    """Primary LAN IP first, then any other adapters (VPN, VirtualBox, ...)."""
    first = primary_ip()
    others = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            others.add(info[4][0])
    except OSError:
        pass
    others -= {first, "127.0.0.1"}
    return [first] + sorted(others)


class FrameServer:
    """Threaded TCP server. handler(header, parts, addr) -> (reply_header, reply_parts)."""

    def __init__(self, port: int, handler, on_error=None, host: str = "0.0.0.0"):
        self.host, self.port = host, int(port)
        self.handler = handler
        self.on_error = on_error or (lambda exc: None)
        self._sock = None
        self._running = False

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((self.host, self.port))
        sock.listen(8)
        self.port = sock.getsockname()[1]
        self._sock, self._running = sock, True
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        sock = self._sock
        while self._running and sock is not None:
            try:
                conn, addr = sock.accept()
            except OSError:
                break
            threading.Thread(target=self._serve, args=(conn, addr), daemon=True).start()

    def _serve(self, conn, addr) -> None:
        with conn:
            try:
                conn.settimeout(180)
                header, parts = recv_frame(conn)
                reply_header, reply_parts = self.handler(header, parts, addr)
                send_frame(conn, reply_header, reply_parts)
            except Exception as exc:  # report, and tell the client if still possible
                self.on_error(exc)
                try:
                    send_frame(conn, {"type": "error", "detail": str(exc)})
                except OSError:
                    pass
