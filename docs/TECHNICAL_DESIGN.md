# CS401 Secure Voice Messaging — Technical Design

**Project v2 — three-laptop secure voice system with a Man-In-The-Middle (MITM).**
This document explains how the system is built, keyed to the actual source. File
references are written as `file.py:line`.

> Academic use only. The weak modes (256-bit RSA, single DES, the autokey cipher,
> and voice cloning) exist to be attacked for the cryptanalysis part of the report.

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
- **UDP broadcast, port 7000** (`BROADCAST_PORT`) — the shared **voice channel**.
  The sender broadcasts to `255.255.255.255:7000`; the receiver **and** the MITM
  receive it just by listening.

The central design choice: the voice channel is a **broadcast medium**, so the MITM
is never a routing hop. It is a passive listener, exactly like sniffing radio — no
ARP spoofing, no man-in-the-route.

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
`msg_id` + `n_chunks` + `index` (`net.py:36-37, 108-129`). The listener reassembles
by `msg_id` (`BroadcastListener._take`, `net.py:204-219`) and drops half-received
messages after 20 s.

---

## 1. How the sender and receiver send messages

Sending lives in `peer_core.py`:

- **Full mode** (`broadcast_voice_full`, `peer_core.py:196-212`) — needs the
  receiver's pinned public key. Builds `meta = {from, to, msg_id, timestamp}`, calls
  `cl.seal()`, then broadcasts header `{type:"voice", mode:"full", ...meta, digest}`
  with parts `[enc_keys, ciphertext, signature]`.
- **Autokey mode** (`broadcast_voice_autokey`, `peer_core.py:214-228`) — encrypts the
  WAV with a shared typed keyword, broadcasts `{type:"voice_autokey"}` + `[ciphertext]`.
  No keys, no signature.

The receiver is **passive**: it listens on TCP (key exchange) and the UDP channel,
and `_on_broadcast` dispatches by type (`peer_core.py:250-256`). Nothing is
"addressed" at the transport level — the `to` field is only metadata inside a
broadcast that everyone hears.

---

## 2. How the MITM intercepts (network side)

Because the channel is UDP broadcast, the MITM just runs its own `BroadcastListener`
on port 7000 and receives every datagram like any device on the hotspot
(`mitm_core.py:83-94`). `_on_frame` records every `voice` / `voice_autokey` frame as
an `Intercept` (`mitm_core.py:201-204`).

Two network capabilities beyond passive sniffing:

- **Finding the receiver** — `discover_receivers` (`mitm_core.py:154-190`) sweeps the
  whole `/24` subnet on TCP 5001 with a 64-thread pool, sending
  `{type:"pubkey_request"}`. Any host that answers `pubkey` is a receiver; results are
  deduped by key fingerprint. So the MITM learns the receiver's IP with no prior knowledge.
- **Appearing to be the sender** — forged frames carry a header field `src_ip` set to
  the sender's IP (`inject_autokey:256-257`, `forge_full:300`). The receiver displays
  that claimed IP (`peer_core.py:269, 314`), so the forgery *looks* like it came from
  the sender's machine.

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

## 5. How the MITM cracks the autokey — `autokey.break_autokey`, `autokey.py:83-99`

A **known-plaintext attack** on the WAV header. The autokey keystream is the keyword
followed by the plaintext itself: `C[i] = (P[i] + K[i]) mod 256`.

- Every recording starts with a standard **44-byte PCM WAV header**, fully predictable
  from the ciphertext length + a guessed sample rate (`wav_header`, `74-80`). So the
  first 44 plaintext bytes are known.
- For a guessed keyword length `m`, the keyword is simply `cipher[i] - header[i] mod 256`
  for `i < m` (`line 94`).
- **Verify** by decrypting the first 44 bytes and checking they reproduce the *whole*
  header (`97`). Because the keystream becomes the plaintext after position `m`, bytes
  past the keyword are chained through recovered plaintext, so a wrong length cannot
  pass. (`MAX_KEYLEN = 32`, kept under 44 so there is always header left to check against.)

Try every common rate × length 1..32; the first match wins, then `autokey_decrypt`
unrolls the whole recording (`98`). The MITM now has the keyword **and a clean sample
of the sender's real voice**.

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

The honest summary: the **256-bit RSA is the one deliberately weak link** (small enough
to factor offline — noted at `320-322`), but the DES+AES payload itself is not
brute-forceable, and without factoring the RSA the sniffer never gets the keys. Autokey
leaks because its keystream touches known plaintext; full mode's keys never travel in a
crackable form.

---

## 7. How the voice forge is done — `voice_mimic.py` + `forge_ai_voice` (`mitm_core.py:264-283`)

- **Precondition** — the MITM must have cryptanalysed an autokey message first, giving
  it `recovered_keyword` + `recovered_audio` (a real voice sample) (`267-268`).
- `mimic()` (`voice_mimic.py:186-203`): with a reference sample and XTTS available,
  `_clone_xtts` (`109-120`) runs **Coqui XTTS v2 zero-shot cloning** — it speaks the
  typed text in the sender's voice, using the recovered sample as the speaker
  reference. `_normalise_tts_text` (`99-106`) pads sentence punctuation so XTTS does not
  clip the ending. If XTTS is absent or fails, it falls back to **pyttsx3 + a pitch
  shift** toward the sender's estimated pitch (`174-183`).
- The forged WAV is broadcast as the sender via `inject_autokey`, with the recovered
  keyword and the `src_ip` spoof (`281-282`). Autokey has no signature, so the receiver
  cannot tell.

---

## 8. How the connection jamming is done

The MITM **cannot drop a broadcast packet** — there is no hop to intercept. So instead
of blocking, it **poisons reassembly**:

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

---

## 9. How the receiver detects tampering and forgery — `peer_core._receive_voice:309-372`

**Tampering (integrity).** The signature covers `{from, to, msg_id, timestamp}` +
`enc_keys` + `ciphertext`. Change any of those and the recomputed digest ≠ what the
sender signed, so `rsa_verify` fails → **`STATUS_TAMPERED`** (`328-331`). Also flagged
TAMPERED if the signature is valid but `to` ≠ this receiver, or decryption errored —
redirected or damaged (`332-336`). As evidence, the header carries the sender's claimed
`digest`, and the receiver logs **original vs computed digest** side by side when they
differ (`366-368`).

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
- **Autokey mode** — there is **no signature**, so the receiver genuinely *cannot*
  distinguish a real message from one the MITM cracked and re-sent. It marks every
  autokey message **`STATUS_UNVERIFIED`** with an explicit "cannot prove it came from
  the named sender" note (`295-298`).

That contrast is the thesis of the demo: **full mode catches the forgery; the weak
autokey mode cannot.**

---

## Status outcomes (quick reference)

| Status | When | Mode |
|--------|------|------|
| `VERIFIED` | signature valid, addressed to me, decrypts, not a replay | full |
| `TAMPERED` | signature fails / wrong recipient / decrypt error | full |
| `REPLAY` | valid but `msg_id` already seen | full / autokey |
| `UNKNOWN SENDER` | no pinned key for the named sender | full |
| `UNVERIFIED` | decrypts, but there is no signature to check | autokey |
