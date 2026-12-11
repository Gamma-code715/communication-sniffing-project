# CS401 Secure Voice Messaging — Technical Design

**Project v2 — three-laptop secure voice system with a Man-In-The-Middle (MITM).**
This document explains how the system is built, keyed to the actual source. File
references are written as `file.py:line`.

> Academic use only. The weak primitives (256-bit RSA, single DES, the academic
> signature, and voice cloning) exist to be attacked for the cryptanalysis part of the report.

---

## Architecture at a glance

Three laptops share one Wi-Fi hotspot / LAN:

| Role | App | Accent |
|------|-----|--------|
| **Sender** | `sender.py` | cyan `TX` |
| **Receiver** | `receiver.py` | emerald `RX` |
| **MITM / Interceptor** | `mitm.py` | amber `INTERCEPT` |

Two network transports (`net.py`):

- **TCP, port 5001** (`DEFAULT_PEER_PORT`) — point-to-point `FrameServer`. Used
  **once**, for the RSA public-key exchange in full mode. This is the *trusted channel*.
  `request` takes a separate `connect_timeout` that bounds the TCP connect alone
  (`net.py:77-82`); key exchange passes `connect_timeout=30` with a generous `timeout=90`
  (`peer_core.py:195`), so an **unreachable** receiver fails in ~30 s instead of hanging the
  full 90 s, while a slow-but-reachable handshake still gets the long read window.
- **UDP broadcast, port 7000** (`BROADCAST_PORT`) — the shared **voice channel**.
  The sender broadcasts to `255.255.255.255:7000`; the receiver **and** the MITM
  receive it just by listening.

The central design choice: the voice channel is a **broadcast medium**, so on a
broadcast-forwarding network the MITM is never a routing hop — it is a passive listener,
exactly like sniffing radio. Where the network drops broadcast, it falls back to an
**active** man-in-the-middle by ARP spoofing (section 2b); the sender and receiver are
unchanged in both cases.

---

## Frame format and the jam-vs-capture flow

![Frame format and jam-vs-capture flow](diagram_frame_and_jam.svg)

Every logical message is the same frame (`net.py:53-90`):

```
[4-byte big-endian header length][JSON header][part1][part2]...
```

The **JSON header is plaintext on purpose** — it plays the role of an IP header
("who it is from"). All secrets live in the binary parts. For broadcast, a frame is
split into ≤1400-byte datagrams (`BC_CHUNK`, chosen to fit one Wi-Fi frame and avoid
IP fragmentation), each prefixed with `struct ">4s16sII"` = magic `CS4V` + 16-byte
`msg_id` + `n_chunks` + `index` (`net.py:36-37`; `pack_chunk`, `net.py:94-95`). The
listener reassembles by `msg_id` (`BroadcastListener._take`, `net.py:273-295`) and drops
half-received messages after 20 s — but **refreshes that 20 s timer on each new chunk**
(`net.py:291`), so a slow, still-arriving message is not reaped mid-transfer.

---

## Delivering long messages over a hostile hotspot

The project description calls for **up to one-minute** voice messages, and getting those
across a university/phone-hotspot Wi-Fi took four fixes, because such networks **drop
broadcast and rate-limit client-to-client floods**:

1. **Unicast fallback** (`broadcast_frame`'s `unicast=` list, `net.py:156-193`;
   `peer_core.py:211, 235`). Broadcast alone never crosses these APs, so every chunk is
   **also** sent directly to the receiver's pinned IP (twice, as cheap loss protection).
   It delivers wherever the TCP key-exchange reached. The broadcast copy is still sent, so the
   MITM keeps sniffing.
2. **8 kHz downsampling** (`audio_io.downsample_wav`, `audio_io.py:51-77`, applied once at
   the sender's single audio choke point `sender.py:249-251`). A 60 s message as raw
   44.1 kHz PCM is ~5.3 MB / ~3,780 datagrams — too many for these APs, which drop enough
   that reassembly never completes. Downsampling voice to telephone-grade 8 kHz cuts it
   **~5.5×** (~0.96 MB / ~690 datagrams). The standard 44-byte WAV header is preserved (it is
   encrypted on the wire like the rest of the clip).
3. **Per-burst pacing** (`net.py:187-195`, `BC_BURST = 64`). A sub-millisecond per-chunk
   `sleep` rounds **up** to the OS timer tick (~15 ms on Windows), which alone stretched a
   long send to ~60 s and tripped the receiver's 20 s reassembly timeout. Pacing is now
   one short pause per 64-chunk (~90 KB) burst instead, independent of timer granularity.
4. **Retry on a full send buffer** (`_sendto_retry`, `net.py:161-174`, called at `202, 205`;
   sockets get a 4 MB `SO_SNDBUF`, `net.py:150, 195`). A ~690-datagram burst can briefly
   overrun the OS send buffer on a slow Wi-Fi, and `sendto` then raises `WSAEWOULDBLOCK`
   (10035) or `WSAENOBUFS` (10055). The old code swallowed that error silently and **dropped
   the chunk**, so a long message lost pieces and never reassembled. `_sendto_retry` instead
   waits 2 ms and retries (up to 20 times) for exactly those two "buffer busy" codes, and
   gives up at once on any other error so a dead target cannot stall the send. This was the
   actual cause of the 60 s message failing to arrive.

### Wildcard bind — why the MITM must not bind its LAN IP

A UDP socket bound to a **specific unicast IP** does **not** receive limited broadcast
(`255.255.255.255`) on Windows — only a socket bound to the wildcard address `""` does. So
both the receiver's and the MITM's `BroadcastListener` bind `addr=""` with `SO_REUSEADDR`
(`net.py:256, 267, 273`; MITM at `mitm_core.py:95-97`). An earlier build bound the MITM to
the laptop's LAN IP to win co-located unicasts and then relayed each chunk to `127.0.0.1`
for a same-machine receiver; that bind silently **blocked the broadcast copy**, so the MITM
saw nothing on a normal network. The LAN-IP bind and the loopback relay were removed. With
the wildcard bind, `SO_REUSEADDR` lets a co-located receiver and MITM **both** receive each
broadcast directly, and on a broadcast-dropping hotspot the MITM gets the traffic through
ARP spoofing (section 2b) instead.

---

## 1. How the sender and receiver send messages

Sending lives in `peer_core.py`:

- **Sending** (`peer_core.py`) — needs the receiver's pinned public key. Builds
  `meta = {from, to, msg_id, timestamp}`, calls `cl.seal()`, then broadcasts header
  `{type:"voice", mode:"full", ...meta, digest}` with parts `[enc_keys, ciphertext, signature]`.
  Full mode is the only mode; the old autokey `voice_autokey` path was removed.

The receiver is **passive**: it listens on TCP (key exchange) and the UDP channel,
and `_on_broadcast` dispatches by type (`peer_core.py:250-256`). Nothing is
"addressed" at the transport level — the `to` field is only metadata inside a
broadcast that everyone hears.

---

## 2. How the MITM intercepts (network side)

Because the channel is UDP broadcast, the MITM just runs its own `BroadcastListener`
on port 7000 and receives every datagram like any device on the hotspot
(`mitm_core.py`). `_on_frame` records every `voice` frame as
an `Intercept`.

Two network capabilities beyond passive sniffing:

- **Finding the receiver** — `discover_receivers` (`mitm_core.py:154-190`) sweeps the
  whole `/24` subnet on TCP 5001 with a 64-thread pool, sending
  `{type:"pubkey_request"}`. Any host that answers `pubkey` is a receiver; results are
  deduped by key fingerprint. So the MITM learns the receiver's IP with no prior knowledge.
- **Appearing to be the sender** — forged frames carry a header field `src_ip` set to
  the sender's IP (set by the forge/tamper helpers). The receiver displays that claimed IP,
  so the forgery *looks* like it came from the sender's machine — but trust is gated by the
  signature, not the IP (section 9).

---

## 2b. ARP-spoofing interception — when the hotspot drops broadcast (`arp_spoof.py`)

Passive broadcast sniffing (section 2) only works where the network floods broadcast to
every client. Many phone hotspots and campus APs **forward unicast but drop broadcast**, so
the sender's voice reaches the receiver (via the unicast fallback) but **never reaches the
MITM** — it is not a broadcast target. `arp_spoof.py` instead puts the MITM *in the path*: a
transparent man-in-the-middle at layer 2. The sender and receiver are unchanged and unaware.

- **Scan for the two IPs** — `sweep_hosts` lists live hosts as `(ip, mac)` so the user picks
  the sender and receiver. It uses a **unicast ICMP ping-sweep of the /24 (96-thread pool),
  then parses the OS ARP table (`arp -a`)** — *not* scapy's `arping`. A 254-wide ARP
  *broadcast* burst is dropped/rate-limited by exactly the APs this targets (the same reason
  broadcast fails); unicast ping is forwarded and populates the ARP table. So the scan needs
  no npcap/admin, and `_dynamic_entries` keeps only dynamic rows, minus the MITM's own IPs.
- **Resolve the two MACs** — `start()` reads each victim's MAC from the **OS ARP table**
  (`_mac_from_arp_table`: ping once to populate it, then `arp -a <ip>`), and only falls back
  to scapy's `getmacbyip` if the table has no entry. This matters because `getmacbyip` sends
  an ARP *who-has* **broadcast**, which the broadcast-dropping hotspot swallows — so it
  returns `None` for both clients even though the unicast ping already put their MACs in the
  OS table (the gateway still resolves, because the AP answers for itself). Reading the table
  the ping fills sidesteps that, exactly as `sweep_hosts` does for the scan.
- **Poison** — `ArpSpoofer._poison_loop` every 1.5 s
  sends forged ARP *replies*: to the sender *"the receiver's IP is at my MAC,"* to the
  receiver *"the sender's IP is at my MAC."* Their ARP caches now point at the MITM, so the
  AP delivers their mutual unicast to the MITM's NIC.
- **Capture + relay (3-stage pipeline)** — an `AsyncSniffer` with BPF `ether dst <my-mac> and
  ip and (sender<->receiver)` catches the redirected frames. The work is split across three
  threads so scapy's **single capture thread does almost nothing** and never stalls:
  1. `_forward` (capture thread) only re-addresses the frame — rewrites the Ethernet source/dest
     to the real MACs — and drops it on a forward `queue.Queue`.
  2. `_forward_loop` (worker) does the slow part: the scapy rebuild + send over **one reused L2
     socket** (`conf.L2socket`, not a fresh `sendp` per packet), so **all** traffic (including
     the TCP key exchange) reaches the far side and both victims stay connected; it then copies
     any UDP-`<port>` payload onto a second queue.
  3. `_intercept_loop` (worker) drains that into `BroadcastListener.inject`, reusing the
     reassembly, cryptanalysis, RSA-break and forge/tamper code unchanged.

  This split is load-bearing, and measured: with the rebuild+send done **inline** in the capture
  thread it cost ~900 µs/packet (~1,100 pps), so a 60 s voice burst (~690 chunks, each unicast
  **twice** = ~1,370 frames arriving in under a second) overran npcap's capture buffer and the
  thread **dropped chunks mid-stream** — and on a broadcast-dropping hotspot the relay is the
  receiver's **only** copy, so each dropped frame is a lost chunk and the message never
  reassembled (shorter messages fit under the buffer, which is why only long ones failed). Moving
  the send and the reassembly onto workers cuts the capture thread to ~270 µs/packet (~3,700 pps,
  3.3× headroom), so it keeps draining npcap through the burst. If a queue ever fills, the
  **intercept** copy is dropped, never the relay — the victims' delivery is never sacrificed to
  the attacker's capture.
- **Restore** — `stop()` re-asserts the correct IP→MAC mappings so the network heals.
  Closing the MITM window runs this too: the GUI binds `WM_DELETE_WINDOW` to `_on_close`
  (`mitm.py:58-62`), which calls `chan.stop()` before destroying the window, so quitting
  mid-attack un-poisons both victims instead of leaving their ARP caches pointing at a MAC
  that has gone away.

Needs **npcap** installed and the MITM run **as administrator** (raw L2 send/sniff), and it is
still defeated by a managed switch/AP with Dynamic ARP Inspection. Broadcast sniffing stays
the default; ARP-spoofing is the fallback for broadcast-dropping networks.

---

## 2c. The live call and how the MITM listens — `live_call.py`, `CallInterceptor` (`mitm_core.py`)

Full mode also carries a **real-time call**, not just store-and-forward messages. `live_call.py`
streams short audio frames and periodically re-keys the session, SRTP-style:

- **Audio frames** — each ~30 ms PCM frame is encrypted with **DES+AES in CTR mode** keyed by the
  current epoch's session keys, carries a **per-frame HMAC** and an `(epoch, seq)` pair, and is sent
  as a `CS4L`-magic datagram on the **same UDP 7000** channel as messages (demuxed by magic in
  `BroadcastListener.on_datagram`). The receiver runs a small **jitter buffer** that plays in
  sequence and treats a gap as silence (loss-tolerant, since CTR frames decrypt independently).
- **Rekeys** — every few seconds the sender picks fresh DES+AES session keys, **RSA-wraps** them to
  the receiver and **signs** them with its own key, tagged with a rolling `epoch` (`seal_rekey` /
  `open_rekey`). The receiver verifies each rekey against the **pinned** sender key before using it,
  so the call has the same authenticity guarantee as a full-mode message.

The MITM's `CallInterceptor` rides the existing sniff/ARP channel. It captures the rekeys and, once
the user runs **Factor receiver RSA & listen** (`break_call`), factors the receiver's 256-bit
modulus (same `factoring.factor_semiprime` as §6b), unwraps **each epoch's** session keys and
**decrypts the call live** into the jitter player. Reading needs **only** the receiver's key — an
eavesdropper does not verify the sender's signature — so this is the live analogue of §6b. A late
joiner simply misses audio before its first captured rekey; a new call (epoch resets) re-anchors the
jitter cursor so the second call still plays.

**Banking the sender's voice while listening.** Every decrypted second is folded into a rolling
per-sender voice profile (`add_voice_reference`, capped at ~30 s, flushed in ~2 s batches by
`CallInterceptor._harvest_voice`) **and** written to `voice_<sender>.wav` in the MITM folder
(`save_voice_profile`). So the MITM builds a clone reference **just by listening**, and
`reference_for` falls back to that saved file — meaning the clone works even after the sender stops
talking or the app restarts, not only during an active forge.

---

## 3. How encryption is done (full mode) — `cl.seal`, `crypto_layers.py:211-246`

Three sequential layers plus a signature:

1. **DES-CBC** — random 8-byte key, random IV prepended, encrypts the raw WAV
   (`des_encrypt`, `64-66`).
2. **AES-CBC** — random 16-byte key, encrypts the DES output *again* (`aes_encrypt`, `77-79`).
3. **RSA-256 key wrap** — the DES key and AES key are each wrapped in their **own**
   PKCS#1 v1.5 block with the *receiver's* public key (`wrap_keys`, `117-119`). Two
   blocks, 64 bytes, because a 256-bit modulus only holds ~21 bytes per block.
4. **Signature** — SHA-256 over `{signed meta} + enc_keys + ciphertext`
   (`envelope_digest`, `178-185`), then a **raw RSA signature over the first 64 bits**
   of that digest with the *sender's* private key (`rsa_sign`, `136-140`). Standard
   signature schemes don't fit a 256-bit key, so this is the academic substitute.

On the wire: `[enc_keys 64B] [AES(DES(audio))] [signature 32B]` plus the plaintext header.

---

## 4. How decryption is done (receiver) — `cl.open_sealed`, `crypto_layers.py:249-289`

Reverse order, **verify first**:

1. Recompute `envelope_digest` over what arrived and `rsa_verify` with the sender's
   **pinned** public key (`260`) — before trusting anything.
2. `unwrap_keys` — RSA-decrypt the two blocks with the receiver's **private** key →
   recover DES + AES keys, with length checks (`271`, `122-129`).
3. `aes_decrypt` then `des_decrypt` → the original WAV (`276-283`).

Returns `OpenResult(signature_ok, audio, ...)`, which `peer_core._receive_voice` turns
into a status (sections 8 and 9).

---

## 5. (removed) Autokey cryptanalysis

v2 originally shipped a weak **autokey** stream cipher and a known-plaintext attack on the WAV
header as a second cryptanalysis target. Both the mode and the attack were **removed**: the
known-plaintext trick needs a per-message 44-byte header and cannot survive live streaming, and the
256-bit RSA already gives a clean, modern break. The **only** cryptanalysis break in v2 is factoring
the 256-bit RSA — section 6b for stored messages, section 2c for the live call.

---

## 6. How the MITM attacks DES+AES — and why it fails

- **The key blocks** — `try_rsa` (`mitm_core.py:311-322`) tries to unwrap the RSA key
  blocks with the MITM's *own* private key. It fails: the keys were wrapped with the
  **receiver's** public key, and only the receiver's private key opens them. The DES/AES
  session keys never fall out.
- **Statistical analysis** (`analysis.py`) — on full-mode ciphertext the MITM measures
  Shannon entropy (~8.0 bits/byte = random, `26-32`), chi-square vs uniform (~255 =
  random, `35-41`), and scans for `RIFF`/`WAVE` markers (`54-55`) — finds none.
- **Brute-force reality check** (`brute_force_demo`, `68-100`) — it actually
  trial-decrypts random `(AES, DES)` pairs against the first block looking for `RIFF`,
  measures the real rate, and extrapolates: DES+AES combined ≈ **2^183 keys** →
  `format_years` reports multiples of the age of the universe.

The honest summary: the **256-bit RSA is the one deliberately weak link**, but the
DES+AES payload itself is not brute-forceable, and *passively* the sniffer never gets the
keys — they never travel in a crackable form. The way in is not the ciphers — it is
**factoring the small RSA modulus**, done next.

---

## 6b. How the MITM actually breaks full mode — factoring RSA-256 (`break_rsa`, `mitm_core.py:424-456`)

DES and AES are strong, but their session keys ride inside a **256-bit RSA block**, and a
256-bit modulus is small enough to factor on a laptop. That is the whole break — recover
the receiver's private key by factoring, then unwrap the session keys and decrypt. Steps,
in code:

1. **Fetch the receiver's public key** `(n, e)` over the trusted TCP port
   (`_fetch_receiver_pubkey`, `mitm_core.py:299-308`) — the same `pubkey_request` the
   key exchange uses. `n` is public by definition; nothing secret is sent here.
2. **Factor the modulus** `n = p · q` (`factoring.factor_semiprime`, called at
   `mitm_core.py:447`). The factorer shells out to **yafu** (`yafu-windows-avx2.exe`, a
   native SIQS/NFS siever bundled in `_internal/tools/`); a 256-bit semiprime falls in
   **seconds**. `factoring.py` parses yafu's `P<n>/C<n>` output back into the two primes,
   with a pure-Python Pollard-rho fallback if yafu is unavailable.
3. **Rebuild the private key.** With `p` and `q` known, the private exponent is
   `d = e⁻¹ mod (p-1)(q-1)` (`inverse`, `mitm_core.py:448`), and
   `RSA.construct((n, e, d, p, q))` rebuilds the *receiver's* full private key
   (`449-451`; it retries with `p`/`q` swapped because pycryptodome requires `p < q`).
4. **Unwrap and decrypt.** `cl.unwrap_keys` opens the two RSA blocks with that rebuilt
   key → the DES and AES session keys (`454`); then `aes_decrypt` + `des_decrypt` recover
   the original WAV (`456`). The plaintext voice is saved and stored on the intercept as
   `recovered_audio` (`458-460`).

The lesson for the report: strong symmetric ciphers do not help if their keys are wrapped
in an RSA key that is too small. The DES+AES "unbreakable" payload is wide open the moment
its 256-bit RSA carrier is factored — key size is the weakest link, not the algorithm.

### Why a 256-bit modulus factors in seconds — but 2048-bit never would

The obvious objection for the report: if "factoring is hard" is what makes RSA safe, how
does yafu win in seconds? Two reasons.

**256 bits is tiny.** Real systems use 2048-bit keys or larger; this project uses 256 on
purpose as the planted weak link.

| | bits of `n` | digits of `n` | each prime |
|---|---|---|---|
| This project | 256 | ~77 decimal | ~128 bits (~38 digits) |
| Real-world minimum | 2048 | ~617 decimal | ~1024 bits |

Note this is *not* brute force: naive **trial division** (test every divisor up to `√n`)
is hopeless even here, because `√n ≈ 2¹²⁸` is still astronomically many candidates. The
break comes from a smarter algorithm, not from trying harder.

**The sieve is sub-exponential, not exponential.** yafu's Quadratic Sieve never tests
divisors one by one. It hunts for a **congruence of squares** — two numbers with
`a² ≡ b² (mod n)` but `a ≢ ±b (mod n)` — because then `(a−b)(a+b)` is a multiple of `n`,
so `gcd(a−b, n)` is a real factor, recovered in one Euclid step. It finds that congruence
by **sieving** a range of values for *smooth* ones (numbers that factor completely over a
small fixed prime base), then solving a linear system over GF(2) to combine enough smooth
relations into a perfect square on both sides. Its cost grows like
`exp(√(ln n · ln ln n))` — the square root in the exponent is the whole story:

- **77-digit `n` (RSA-256):** on the order of 10⁹–10¹⁰ operations → seconds on a laptop,
  comfortably inside the Quadratic Sieve's practical range (~100 digits).
- **617-digit `n` (RSA-2048):** the same formula explodes past any machine's reach for a
  human lifetime — and for inputs that large yafu switches to the Number Field Sieve,
  which is faster still but remains far out of range (record factorings top out near
  250 digits after multi-year global efforts).

So nothing about RSA itself is broken: the algorithm is identical at both sizes — only the
modulus shrank, from "longer than the age of the universe" to "a coffee break." The
age-of-the-universe figure the `brute_force_demo` prints above guards the DES/AES keyspace
and a *real*-size key; it never protected this 256-bit carrier.

Once `recovered_audio` is set, the MITM can also **re-send** that content (section 7).

---

## 7. How the voice forge is done — `voice_mimic.py` + `forge_ai_voice` (`mitm_core.py`)

- **Precondition** — the MITM must have broken a message first (**Factor RSA-256 & decrypt**),
  giving it `recovered_audio` (a real voice sample); the rolling per-sender voice profile
  (sections 2c and 7d) is used as the reference when one has been accumulated.
- `mimic()` (`voice_mimic.py`): with a reference sample and XTTS available,
  `_clone_xtts` (`109-120`) runs **Coqui XTTS v2 zero-shot cloning** — it speaks the
  typed text in the sender's voice, using the recovered sample as the speaker
  reference. `_normalise_tts_text` (`99-106`) pads sentence punctuation so XTTS does not
  clip the ending. If XTTS is absent or fails, it falls back to **pyttsx3 + a pitch
  shift** toward the sender's estimated pitch (`174-183`).
- The forged WAV is re-sealed with the receiver's real public key and broadcast as the sender
  via `_send_full_as_sender` (section 7b), with the `src_ip` spoof. Signed with the MITM's own
  key the receiver flags it **TAMPERED**; once the sender's key is factored it is signed as the
  sender and accepted **VERIFIED**.

---

## 7b. Full-mode forge and tamper — re-using the RSA-broken audio

Both now build on section 6b: they re-send the **real recovered audio**, so the MITM must
first have run *Factor RSA-256 & decrypt*. They share one helper, `_send_full_as_sender`
(`mitm_core.py:310-324`): it fetches the receiver's **real** public key, re-seals the
audio with `cl.seal` using that key but **signs with the MITM's own key**
(`self.attacker_key`), and broadcasts it as the sender (spoofed `src_ip`). Because the
keys are wrapped with the receiver's real public key, the receiver **can unwrap and play**
the audio — but the signature is the MITM's, so it never matches the sender's pinned key.

- **Full forge** (`forge_full`, `mitm_core.py:359-377`) re-sends `recovered_audio`
  unchanged. Point made: breaking **confidentiality** (reading the message) does *not*
  break **authenticity** — the receiver plays the genuine voice yet flags it `TAMPERED`.
- **Tamper** (`tamper_full`, `mitm_core.py:379-401`) first runs the recovered WAV through
  `audio_io.bleep_sections` (`audio_io.py:80-96`), which overwrites a few evenly-spaced
  time slices with a modest 1 kHz **bleep** (replaced in place, same length and rate),
  then sends it the same way. The receiver plays the sender's voice with audible bleeps
  over the altered parts **and** marks it `TAMPERED`, so the tampering is both *heard* and
  *caught*. (The earlier version flipped ciphertext bytes, which arrived as undecryptable
  static; re-sealing makes the tamper playable so the demo is concrete.)

---

## 7c. Record → text → voice forge — `stt.py` (OpenAI Whisper)

Instead of *typing* the fake sentence, the attacker can **speak it** and have it re-voiced
as the sender. The MITM records from its microphone (`audio_io.Recorder`); `stt.transcribe`
resamples the take to mono 16 kHz float32 and runs **OpenAI Whisper** (`base` model, offline
after a ~75 MB first-run download, reusing the bundled torch) to get text; that text is fed
straight into the existing `forge_ai_voice` path (section 7), so it is spoken in the sender's
cloned voice and sent. The GUI's **Record & forge** button chains record → transcribe →
forge and also shows the transcription. The cloned voice sample is the `recovered_audio` from
the RSA break (section 6b). Whisper is imported lazily, so the rest of the MITM runs without it.

## 7d. Live re-voicing — FreeVC voice conversion + GPU

For the **live-call** forgery (UPGRADE_PLAN §3.2 B2 / §3.8) the MITM re-voices the sender's
**own decrypted words**, not typed or re-spoken text. `mitm_core._revoice_segment` prefers
**Coqui FreeVC** voice conversion (`voice_mimic.convert`, audio → audio): it maps the decrypted
call audio into the sender's voice **directly**, keeping the words and prosody with **no
speech-to-text step**, and falls back to transcribe (Whisper) → XTTS clone only when FreeVC is
unavailable or fails. Both FreeVC and XTTS load on the **GPU** automatically when a CUDA-enabled
PyTorch is installed (`voice_mimic._pick_device`; `CS401_DEVICE=cpu|cuda` overrides); on a
CPU-only install they run as before. On the project's NVIDIA T1200, FreeVC re-voices a 3 s clip
in **~0.2 s** (vs **~30 s** on CPU, ≈140×, ~1.5 GB VRAM), turning the re-voice from an offline
step into a **near-real-time** one. A CUDA build of the MITM exe (built from a CUDA venv) bundles
the GPU runtime; the Sender/Receiver exes stay lite and torch-free.

---

## 7e. The live-call forge, speak-as-sender, and model preload

`start_forge_live` (`mitm_core.py`) turns listening (§2c) into an active attack. It factors the
**sender's** key too (so it can sign as them), sets `call_block` so the ARP relay **drops the real
sender's frames** (without an in-path ARP spoof the receiver would hear both, and the app warns),
and starts `CallForger` — which mirrors the real sender: it rolls its own signed, RSA-wrapped rekeys
(signed with the **factored sender key**, so the receiver verifies them and marks the call
**VERIFIED**) and CTR-encrypts the audio fed to it. The `_revoice_loop` drains the decrypted real
audio, and `_revoice_segment` re-voices it with FreeVC (§7d) back into the forged stream — the
caller's **own words in their own voice**, a few seconds behind.

`speak_as_sender` is the complement for when the sender is **silent**: it clones a **typed**
sentence in the banked voice (§2c) via `voice_mimic.mimic` and streams it through the same
`CallForger`, so the MITM can put arbitrary words in the sender's mouth mid-call. The GUI exposes it
as the **Say as sender** box + **Speak in sender's voice** button, enabled only while forging.

**Model preload.** Whisper and the Coqui models download (~1.8 GB for XTTS) and load lazily on first
use, which would stall the first forge. `stt.warm_up` / `voice_mimic.warm_up` load them on demand,
`preload_models.py` runs both from the command line before a demo (so the cache is warm and offline-
ready), and the MITM GUI calls them on a **background thread at startup** (`_warm_models`, skipped
with `CS401_NO_WARMUP=1`), so the models are resident by the time the attacker is ready.

---

## 8. How the connection jamming is done

Jamming works two different ways depending on how the MITM is positioned.

**Broadcast sniffing (not in the path).** The MITM **cannot drop a broadcast packet** — there
is no hop to intercept. So instead of blocking, it **poisons reassembly**:

- `net.flood_garbage` (`net.py:132-149`) broadcasts many random chunks that **reuse the
  victim's `msg_id` and chunk count**, each prefixed with `JAM_TAG`. The receiver's
  reassembler stores `chunks[index]` with last-writer-wins (`net.py:213-217`), so by the
  time it has "n chunks" they are a mix of real + garbage → parse fails / corrupt audio.
- But the MITM still wants the real message. In `_on_chunk` (`mitm_core.py:113-146`),
  for a foreign `msg_id` while blocking it: starts the `flood_garbage` thread **once**
  (`126-131`), and simultaneously keeps the **untagged real chunks** in `_capture`
  (`132-134`). `JAM_TAG` lets it skip its *own* garbage echoes (`122`). When it holds all
  `n` real chunks it reassembles and raises a **"BLOCKED (jammed; receiver gets static)"**
  intercept it can Listen / Cryptanalyse (`135-144`) — it reads the message *before* the
  receiver can, while the receiver gets only noise.
- Self-protection: the MITM registers `mid`s it broadcast itself in `_own_mids`
  **before sending** (`_broadcast_own`, `243-249`), so its own forgeries are never
  jammed by its own flood.

**ARP-spoofing (in the path).** When ARP-spoof is active the receiver's **only** copy is the
MITM's relay, so jamming is simply **not forwarding** the voice. `ArpSpoofer._relay_one` checks
`is_blocking()` (wired to `MitmCore.block_enabled`): while blocking, a voice frame is **dropped
from the relay** (the receiver gets nothing — cleaner and more complete than flooding, which the
broadcast-dropping hotspot would discard anyway) but is **still handed to the intercept worker**,
so the MITM reads the message and shows the same `BLOCKED` intercept. Non-voice frames (the TCP
key exchange, everything else) are always relayed, so the link stays up; and the MITM's own
forgeries never traverse the relay (the BPF only matches `sender<->receiver`), so they are
unaffected. The broadcast `flood_garbage` still fires from `_on_chunk`, but it is harmless here —
it is dropped by the very network that forced ARP-spoof in the first place.

---

## 9. How the receiver detects tampering and forgery — `peer_core._receive_voice:309-372`

**Tampering (integrity).** The signature covers `{from, to, msg_id, timestamp}` +
`enc_keys` + `ciphertext`, so trust is really a signature check. The MITM's tamper and
full forge (section 7b) re-seal with the receiver's real public key but sign with the
**MITM's own** key, so `rsa_verify` against the sender's pinned key fails →
**`STATUS_TAMPERED`** — while the audio still decrypts and **plays** (bleeps and all),
because it was wrapped with the receiver's real key. A message is also flagged TAMPERED if
the signature is valid but `to` ≠ this receiver, or if decryption errored — redirected or
damaged. (When a message instead carries the *sender's* original signed header but altered
bytes, the recomputed digest differs from the header's `digest` and the receiver logs
**original vs computed digest** side by side.)

**Forgery (authenticity).** Trust is bound to the **pinned public key** from the
one-time TCP exchange (`pin_contact`, `160-175`; `approve_contact` asks the user before
pinning a *new* name, `241`):

- A full-mode forgery (`forge_full`) must be signed with the **MITM's own** private key,
  because it does not have the sender's. The receiver verifies against the sender's
  *pinned* key → mismatch → TAMPERED (`mitm_core.py:296-303`; `peer_core.py:328`). The
  spoofed `src_ip` is cosmetic — **the signature, not the IP, gates trust**
  (`peer_core.py:314`).
- **Key-substitution defense** — re-pinning the sender's name with a different key
  raises `KeyMismatchError` (`166-170`), so the MITM cannot quietly swap the pinned key.
- **Unknown sender** — no pinned key → `STATUS_UNKNOWN`, cannot verify at all (`324-327`).
- **Sender-key factoring defeats it** — if the MITM also factors the **sender's** 256-bit
  key (`factor_sender_key`), it signs the forgery with the sender's own rebuilt private key,
  so `rsa_verify` against the pinned key **passes** and the receiver accepts it as
  **VERIFIED**. That is the one way a forgery goes undetected — and it needs the *same*
  undersized-key weakness, now applied to the sender.

That is the thesis of the demo: breaking confidentiality does **not** break authenticity (the
signature still catches the forgery) **until** the attacker factors the sender's key too — at
which point the too-small key has cost both.

---

## Status outcomes (quick reference)

| Status | When |
|--------|------|
| `VERIFIED` | signature valid, addressed to me, decrypts, not a replay |
| `TAMPERED` | signature fails, or decryption error |
| `OTHER RECIPIENT` | signature valid but addressed to someone else |
| `REPLAY` | valid but `msg_id` already seen |
| `UNKNOWN SENDER` | no pinned key for the named sender |
