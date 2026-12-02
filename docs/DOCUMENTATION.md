# CS401 — Secure Voice Messaging: Project Documentation

A three-node secure voice-messaging system — **Sender**, **Receiver**, and a
**Man-in-the-Middle (MITM)** interceptor — built to demonstrate, in a controlled academic
setting, both sound cryptographic design and the concrete failure modes that appear when
cryptographic parameters are chosen poorly.

---

## 1. The idea

The project teaches one lesson hands-on: **"using encryption" is not the same as being secure.**
Two things decide real security — **key size** and **authentication** — and the system proves it by
running two contrasting modes on the same voice channel:

| | **Full mode** (strong) | **Autokey mode** (weak) |
|---|---|---|
| Ciphers | DES + AES + RSA-256 key wrap | one autokey stream cipher |
| Setup | one-time RSA key exchange | a shared typed keyword |
| Signature | yes (authenticity) | none |
| Can the MITM forge it? | **no — caught by the signature** | **yes — undetectable** |

Two primitives are **deliberately weak** so they can be broken for the cryptanalysis deliverable:
the **256-bit RSA** key and the **autokey** cipher. The strong path (DES inside AES inside
RSA-wrapped keys, plus a signature) resists the same attacks — the difference is entirely in the
parameters and the presence of a signature.

---

## 2. How it works

### 2.1 Architecture and transports

![System architecture](diagrams/architecture.svg)

Three applications run on three machines sharing one Wi-Fi LAN / hotspot:
`sender.py`, `receiver.py`, `mitm.py`. Two transports (`net.py`):

- **TCP, port 5001** — a point-to-point *trusted* channel used **once** per session for the RSA
  public-key exchange in full mode.
- **UDP broadcast, port 7000** — the shared **voice channel**. The Sender broadcasts to
  `255.255.255.255:7000`; the Receiver **and** the MITM receive it just by listening.

The channel is a **broadcast medium**: the MITM does not need to sit on the routing path, it simply
listens — exactly like sniffing radio. Secrecy of the *path* buys nothing; security must come from
**locking** the message, not hiding it.

### 2.2 Frame format and reliable delivery

![Frame format and jam-vs-capture](diagram_frame_and_jam.svg)

Every message is framed as `[4-byte length][JSON header][binary parts…]`. The **JSON header is
plaintext on purpose** (it plays the role of an IP header: `type`, `mode`, `from`, `to`, `msg_id`,
`timestamp`, `digest`, `src_ip`); all secrets live in the binary parts. For broadcast, a frame is
split into ≤1400-byte datagrams (one Wi-Fi frame, no IP fragmentation), each prefixed with a magic
value, a 16-byte message ID, a chunk count, and an index. The listener reassembles by message ID
and drops a half-received message after 20 s of inactivity — refreshing that timer on each new
chunk, so a slow but progressing transfer is not reaped mid-flight.

Delivering **up to one-minute** messages over university / phone-hotspot Wi-Fi (which drops
broadcast and rate-limits client floods) needed **four** measures:

1. **Unicast fallback** — every chunk is also sent directly to the Receiver's pinned IP (twice),
   since broadcast alone rarely crosses these APs. The broadcast copy is still sent so the MITM
   keeps observing.
2. **8 kHz downsampling** — audio is downsampled once at the Sender's single entry point, cutting a
   60 s message from ~5.3 MB (~3,780 datagrams) to ~0.96 MB (~690 datagrams). The 44-byte WAV
   header is preserved, so the autokey attack still applies.
3. **Per-burst pacing** — the Sender pauses once per 64-chunk burst instead of after every chunk
   (a sub-ms per-chunk sleep rounds up to the ~15 ms OS tick and blows past the 20 s window).
4. **Retry on a full send buffer** — a 4 MB `SO_SNDBUF`, plus a short wait-and-retry on a transient
   "buffer busy" error (`WSAEWOULDBLOCK` / `WSAENOBUFS`) instead of silently dropping the chunk.
   This was the actual root cause of long messages failing to arrive.

> A Windows detail: a UDP socket bound to a specific unicast IP does **not** receive limited
> broadcast — only a wildcard-bound socket does. Both the Receiver's and the MITM's listeners bind
> the wildcard address with `SO_REUSEADDR`.

### 2.3 Full-mode cryptography

![Full-mode cryptographic pipeline](diagrams/crypto_pipeline.svg)

Full mode applies three sequential layers plus a signature (`crypto_layers.py`):

1. **DES-CBC** — random 8-byte key + IV encrypt the raw WAV.
2. **AES-CBC** — random 16-byte key encrypts the DES output again.
3. **RSA-256 key wrap** — the DES and AES keys are each wrapped in a PKCS#1 v1.5 block with the
   **receiver's** public key (two 64-byte blocks; a 256-bit modulus holds ~21 bytes per block).
4. **Signature** — SHA-256 over `{signed meta} + enc_keys + ciphertext`, then a raw RSA signature
   over the first 64 bits of that digest with the **sender's** private key (a simplified academic
   substitute, since standard padding does not fit a 256-bit key).

On receipt the Receiver **verifies first**: it recomputes the digest and checks the signature
against the sender's **pinned** public key before unwrapping keys and decrypting. Any signature
mismatch, wrong recipient, or decryption error is reported as **TAMPERED**, not trusted.

### 2.4 Autokey mode (the weak path)

The Sender and Receiver agree on a **numeric keyword** beforehand and use it to scramble the WAV
with an autokey stream cipher — no handshake, no keys sent, **no signature**. It exists purely so
the report has something to crack.

### 2.5 MITM interception

![MITM interception](diagrams/mitm_interception.svg)

- **Passive broadcast sniff** — where the network forwards broadcast, the MITM runs its own
  listener on port 7000 and hears every datagram like any other device (`mitm_core.py`). It can also
  **discover the Receiver** with a subnet TCP-5001 `pubkey_request` sweep.
- **ARP-spoof relay** — where the network **drops** broadcast (phone hotspots, campus APs), the
  MITM becomes a transparent Layer-2 man-in-the-middle (`arp_spoof.py`): it finds the two hosts
  with a ping sweep + the OS ARP table, **poisons** both ARP caches (every 1.5 s) so their mutual
  unicast lands on the MITM, then **captures and re-addresses** each frame to the real destination
  MAC so both victims stay connected and unaware. A three-stage pipeline (capture-thread →
  forward-worker → intercept-worker) keeps the scapy capture thread free so a 60 s burst is relayed
  without dropping chunks. Closing the MITM restores the correct ARP mappings.

### 2.6 Cryptanalysis

![Cryptanalysis flow](diagrams/cryptanalysis.svg)

- **Autokey — known-plaintext attack.** Every recording begins with a standard 44-byte WAV header,
  fully predictable from the ciphertext length and a guessed sample rate. Subtracting the known
  header from the ciphertext recovers the keyword; a wrong keyword length cannot reproduce the whole
  header. The MITM ends up with the keyword **and a clean sample of the sender's voice**.
- **Full — factoring RSA-256.** The symmetric layer itself is not the weak point (DES+AES ≈ 2^183
  keys → far past the age of the universe; the RSA blocks can't be unwrapped with the MITM's own
  key). The break is the **256-bit RSA**: the MITM fetches the receiver's public modulus over
  TCP 5001 and factors it with a **quadratic sieve** (`yafu`), in seconds on a laptop (Pollard-rho
  fallback). From the two primes it rebuilds the private key, unwraps the session keys, and decrypts.
  A 2048-bit modulus is far outside that range — the vulnerability is **key size, not algorithm**.

### 2.7 Forgery, tampering, jamming

Once the keyword or RSA private key is recovered, the MITM has a voice sample and can re-encrypt
messages the Receiver will accept. It can: (1) speak **typed text in the sender's cloned voice**
(zero-shot cloning via `voice_mimic.py`, pitch-shift fallback); (2) **record** a sentence,
**transcribe** it with offline Whisper (`stt.py`), and re-voice it as the sender; or (3) **re-send**
recovered audio unchanged, or with sections replaced by an audible **bleep** to show detectable
tampering. It can also **jam**: it cannot delete a broadcast packet, so it floods garbage chunks
reusing the victim's `msg_id` (the Receiver reassembles noise) while keeping the real chunks for
itself. In the ARP-spoof case jamming is simpler — the MITM is in the path, so it just **drops** the
voice relay while still capturing it.

### 2.8 Tamper & forgery detection (the thesis)

The Receiver's trust is built entirely on the **signature** checked against a **pinned** public key:

- **Full mode catches forgery** — a forged/tampered message is signed with the MITM's own key, which
  does not match the sender's pinned key → **TAMPERED**, even when the audio decrypts and plays. The
  spoofed `src_ip` is cosmetic; only the signature gates trust. Re-pinning a sender's name under a
  different key is explicitly rejected (no quiet key substitution).
- **Autokey mode cannot** — with no signature, a recovered-and-resent message is indistinguishable
  from a genuine one, so the Receiver can only mark it **UNVERIFIED**.

---

## 3. Results

- **Encryption ≠ authentication.** Full mode detects every forgery, tamper, and replay even after
  the attacker fully breaks confidentiality; autokey mode detects none. This contrast is the
  project's central demonstration.
- **Key size decides factorability.** A deliberately planted 256-bit RSA modulus factors in seconds
  with a quadratic sieve, while a real 2048-bit modulus remains infeasible — the weakness is the
  parameter, not RSA/DES/AES as algorithms.
- **Reliable long-message delivery** across broadcast-dropping Wi-Fi was achieved with the four
  measures in §2.2; a measured finding during ARP-spoof work showed the relay must keep the scapy
  capture thread minimal (≈900 µs → ≈270 µs per packet) or npcap drops chunks on a 60 s burst.
- **Transparent interception** works on both broadcast-forwarding and broadcast-dropping networks,
  the latter via ARP spoofing with OS-ARP-table MAC resolution and L2-unicast poisoning.

---

## 4. Unit tests

The project ships **~52 automated tests** across three suites (plus a timing benchmark). They run
with Python's built-in `unittest` — no third-party test runner needed:

```bash
python -m unittest discover -p "test_*.py"
# or a single suite:
python -m unittest test_integration -v
```

### Coverage by area

| Suite | Tests | What it verifies (examples) |
|---|---:|---|
| **`test_crypto.py`** — crypto layers | ~21 | DES/AES round-trips and padding; RSA-256 key is 256-bit; two-block key wrap/unwrap; wrong key cannot unwrap; full seal→open pipeline; **tamper breaks the signature**; forged signer detected; ciphertext looks random; autokey round-trip and many keyword lengths; wrong keyword is not WAV; **cryptanalysis recovers the keyword + audio** and fails on non-WAV; 8 kHz downsample stays usable; bleep edits audio in place; Whisper STT resamples to 16 kHz and returns text; corrupt key file is regenerated; stale pinned keys dropped, good ones kept. |
| **`test_factoring.py`** — RSA break | 5 | yafu output parsing pulls the two primes; accepts probable-prime (`PRP`) lines; no-factor output gives empty; a small semiprime factors via the Pollard-rho fallback; a large key without yafu raises cleanly. |
| **`test_integration.py`** — end-to-end | 26 | full-mode delivery; MITM **sniffs and cracks autokey** but **cannot crack full**; autokey received is UNVERIFIED; AI-voice forgery accepted in autokey; replay detected; MITM **factors RSA-256 and decrypts**; full forge / tamper flagged TAMPERED yet playable; message for another recipient not falsely tampered; block-mode **jam** corrupts only foreign messages while capturing the real one; MITM ignores its own broadcast; wildcard bind sniffs broadcast; **long message paces per burst and reassembles**; slow sender not reaped mid-flight; `sendto` **retries on a full buffer** instead of dropping; ARP capture injects as an intercept; ARP sweep fails gracefully without npcap; ARP table parse; OS-ARP-table MAC lookup; **ARP relay jam drops voice but still captures**. |
| `test_factoring_timing.py` | — | A timing benchmark (measures real yafu factoring time); not a pass/fail unit test. |

All suites pass on the reference build. The tests are deliberately **behavioural** — each asserts a
concrete security property (a wrong key fails, a tamper is caught, a long message reassembles)
rather than just exercising code, so a regression in any demonstrated property fails a test.

---

## 5. Running the apps (brief)

Run each role on its own machine (the MITM as **administrator** for ARP spoofing, which also needs
**npcap**):

```bash
python sender.py --name Alice
python receiver.py --name Bob
python mitm.py            # run as Administrator
```

Full mode: on the Sender, type the Receiver's IP and press **Exchange keys** once, then record and
**Encrypt & Broadcast**. Autokey mode: set the **same number** on both sides. On the MITM, press
**Start sniffing** (or **Start ARP-spoof** on a broadcast-dropping hotspot), then **Cryptanalyse**
(autokey) or **Factor RSA-256** (full) to decrypt, and **Forge / Tamper / Replay** to attack.

> Academic use only. The weak modes (256-bit RSA and the autokey cipher) exist to be attacked for
> the cryptanalysis component; they are not recommended practice.
