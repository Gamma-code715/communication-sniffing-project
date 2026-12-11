# CS401 — Secure Voice Messaging: Upgrade Plan (v2 requirements)

This document scopes the changes requested by the supervisor and in follow-up discussion, mapped to
the current codebase. For each item it gives the goal, the files affected, a feasibility note, an
implementation sketch, and a test plan. **Status: this plan has now been fully implemented** — the
status table in §2 marks every item DONE; the sections below are kept as the original design record.

---

## 1. Context

The current system is **message-based**: the Sender records a complete voice clip, encrypts the whole
clip (full mode = DES + AES + RSA-256 key wrap + signature; plus a weak *autokey* mode), broadcasts it
in chunks, and the Receiver reassembles then plays it. A Man-in-the-Middle (MITM) sniffs the shared
channel (passively, or via ARP spoofing on broadcast-dropping Wi-Fi), factors the 256-bit RSA with a
quadratic sieve (**yafu**) to decrypt, and can forge messages in the sender's cloned voice
(**XTTS v2** + **Whisper**).

The new requirements turn this into a **live, call-style** system with a more capable attacker, and
simplify the crypto story by dropping the autokey mode. The attacker model also changes: the MITM is
**not on the network from the start** — it guesses the hotspot password, connects, inserts itself into an
**already-running** call (ARP spoofing), and then chooses a **passive** attack (decrypt and listen) or an
**active** attack (block the Receiver and forge the Sender's voice). That "joins late" timing has a
concrete crypto consequence (periodic rekeying) detailed in §3.2.1.

---

## 2. Status at a glance

| Requirement | Current state | Change needed | Risk/effort |
|---|---|---|---|
| **Live streaming** (phone-call style) | ✅ DONE (A + B1 + B2) — a secure live call (session keys + rekeying + CTR frames + jitter buffer); the MITM PASSIVELY intercepts it (factor the receiver's key → decrypt), and ACTIVELY forges it (factor the sender's key, jam the real sender, re-voice their words as a VERIFIED clone) | None | — |
| **Remove autokey** | ✅ Done — autokey deleted; forge runs off the RSA break | None | — |
| **Wi-Fi: scan → crack → connect** | ✅ Done — `wifi_access.py` (netsh scan/connect) + `wpa_crack.py` (WPA2 cracker, rules, hc22000) + MITM panel | None | — |
| **Jam toggle + forge-as-sender** | ✅ Done — jam blocks real audio; factoring the sender's key signs forgeries AS the sender (receiver accepts VERIFIED) | None | — |
| **Noise-robust STT** | ✅ Done — Whisper `small` + high-pass/denoise/normalize, faster-whisper backend | None | — |
| **Voice mimic from the stream** | ✅ Done — per-sender rolling voice profile (30 s) accumulated from every cracked message; clone uses it | None (stream feed hooks the same API in §3.2) | — |
| **yafu quadratic sieve breaks RSA** | ✅ Already implemented | None | — |
| **AI voice mimic of the sender** | ✅ Already implemented (XTTS v2) | None (minor streaming tweak) | — |
| **Direct voice conversion + GPU** | ✅ DONE (§3.8) — FreeVC audio→audio re-voice (keeps the words/prosody, **no STT**) preferred in the B2 live forge; FreeVC/XTTS auto-use a CUDA GPU (~140× on the T1200); CUDA MITM exe + GPU source runtime | None | — |

---

## 3. Work items

### 3.1 Remove autokey  *(do this first — it unblocks the rest)*
- **Goal:** drop the weak autokey mode; keep only the strong full mode.
- **Files:** delete `autokey.py`; remove autokey branches in `peer_core.py`, `sender.py`, `receiver.py`,
  `mitm_core.py`, `mitm.py`; drop autokey tests in `test_crypto.py` / `test_integration.py`.
- **Why it helps:** the autokey cryptanalysis relied on the 44-byte WAV-header known-plaintext attack,
  which **breaks under live streaming** (no per-message header). Removing autokey removes that snag, and
  the only remaining break is RSA factoring (yafu), which survives streaming. Forgery is still caught —
  the MITM must re-sign with its own key, so full mode flags it **TAMPERED**.
- **Tests:** full-mode path passes end-to-end; no dangling autokey references; grep confirms removal.

### 3.2 Live streaming — the central change
- **Goal:** audio flows continuously like a phone call: capture a small frame (~20–40 ms) → encrypt →
  send immediately → the Receiver plays it on arrival through a jitter buffer, tolerating lost frames.
- **Files & changes:**
  - `audio_io.py` — replace record-to-WAV / play-WAV with a **continuous input stream** (mic callback)
    and a **jitter-buffered playback** that plays frames as they arrive and drops late ones.
  - `net.py` — replace "reassemble all chunks or fail (20 s reaper)" with an **RTP-like** path: per-frame
    **sequence number + timestamp**, play-or-drop, small jitter buffer; loss degrades the call, never
    kills it.
  - `crypto_layers.py`, `peer_core.py` — **session-key model** (as in SRTP): RSA transports the **DES+AES
    session keys** once at call setup (**RSA never encrypts the audio**); every audio frame is then
    encrypted with **DES+AES in CTR mode** under those keys (CTR so each frame is independently
    decryptable despite loss), authenticated by a **per-frame MAC** (per-frame RSA signing is far too
    slow). The keys are **re-sent periodically (rekeying)** so a MITM that joins mid-call can still obtain
    them — see §3.2.1.
  - `sender.py`, `receiver.py` — GUIs become **Start call / End call** instead of Record / Send.
  - `mitm_core.py`, `mitm.py` — intercept, decrypt, jam and forge operate on the live frame stream.
- **Feasibility:** feasible, but it is the largest change and touches the core. Expect this to be the
  bulk of the work.
- **Tests:** end-to-end **latency** sub-second; **loss tolerance** (drop 5–20 % of frames, call continues);
  **session crypto** (DES+AES stream under session keys; MITM factoring the RSA recovers the keys and
  decrypts the stream); **continuity** of a 60 s call; live forgery streamed in real time.

#### 3.2.1 Session keys, rekeying, and the late-joining MITM

The MITM is **not present at call setup** — it guesses the hotspot password, connects, and only *then*
inserts itself (via ARP spoofing) into an **already-established** Sender↔Receiver call. Two facts follow:

1. **RSA only transports the keys; DES+AES encrypt the audio.** At setup the Sender generates random
   DES (8 B) and AES (16 B) **session keys**, RSA-wraps them with the Receiver's public key, signs the
   block, and sends it once; every audio frame for the call is then DES+AES-encrypted under those keys.
   So *reading the call = obtaining the session keys*, and the only thing protecting them is the
   256-bit RSA that wrapped them.
2. **A late joiner missed the one-time key delivery**, so it cannot decrypt — unless the protocol
   **re-sends the RSA-wrapped session keys periodically (rekeying, every few seconds / every *K* frames,
   each tagged with a `key_epoch`)**. Rekeying is standard (SRTP/DTLS) and is **required** here: it gives
   the late MITM a capture opportunity after it joins. **Design decision: add periodic rekeying.** (The
   current *message* model already behaves this way because each message carries its own wrapped keys;
   streaming loses that property unless rekeyed.)

The MITM fetches **both** parties' public keys over TCP 5001 at any time (they answer `pubkey_request`),
so joining late does not stop it from getting the keys it needs to factor. It then chooses:

- **Passive (listen & decrypt)** — needs the **Receiver's** key. Capture the next rekey block → factor
  the Receiver's 256-bit modulus (yafu) → unwrap → DES+AES session keys → decrypt all frames from that
  epoch onward. (It only misses audio sent before its first captured rekey.)
- **Active (block & forge)** — needs the **Sender's** key. To forge *undetectably* (not merely be flagged
  TAMPERED), the MITM must sign as the Sender, so it factors the **Sender's** 256-bit modulus → the
  Sender's private key. It then **drops the real Sender's frames** (block) and **impersonates a rekey
  "from the Sender"**: new session keys wrapped with the Receiver's public key, **signed with the Sender's
  factored key**, followed by cloned-voice frames. The Receiver verifies against the Sender's pinned key,
  which now matches, and accepts the forged call as genuine. (Without factoring the Sender's key, the
  forgery is still *detected* as TAMPERED — a useful contrast to demonstrate.)

So the sharpened thesis: **256-bit RSA is weak for both parties** — factoring the Receiver's key buys
*reading*, factoring the Sender's key buys *impersonation* — and yafu does each in seconds, fast enough
to run live. This also means the active forgery does **not** require decrypting the original stream; it
replaces the session entirely.

**Implementation specifics for this:**

- `peer_core.py` — a rekey timer: periodically re-run `establish_session`, send a fresh signed,
  RSA-wrapped key block with an incrementing `key_epoch`; frames carry their epoch; the Receiver swaps
  keys on each valid rekey.
- `mitm_core.py` — *passive:* capture a rekey block, `break_rsa(receiver_pub)`, `open_session`, decrypt
  that epoch onward. *active:* `break_rsa(sender_pub)` → Sender private key; generate a new session,
  wrap to the Receiver's public key, **sign with the Sender's key**, send as a rekey, stream cloned-voice
  frames, and drop the real Sender's frames in the relay.
- `mitm.py` — a **Passive / Active** mode switch alongside the Wi-Fi scan/crack panel.
- `arp_spoof.py` — already intercepts and can selectively drop; active mode couples "drop real" with
  "inject forged."

### 3.3 Wi-Fi access — scan, crack, connect
- **Goal:** the MITM is **not** pre-connected: scan networks, choose the hotspot, recover its password,
  then connect (password entered manually is acceptable).
- **Files:** restore `hotspot password cracking/wpa_crack.py`; add `wifi_access.py` (scan + optional
  connect helpers); add a Wi-Fi panel to `mitm.py`.
- **Implementation:**
  - **Scan / choose** — `netsh wlan show networks mode=bssid` (native Windows) lists SSIDs; the panel
    shows them and the user picks the target.
  - **Crack (stronger than the demo list)** — ship a real wordlist (**rockyou**), add **mutation rules**
    (capitalize, leet, append digits/years → e.g. `Summer2024!`), and **export the handshake to hashcat
    `.hc22000`** so serious cracking can run on GPU; the built-in Python `PBKDF2→PTK→MIC` cracker handles
    wordlist+rules for the live demo.
  - **Connect** — user types the recovered password into Windows (or an optional `netsh wlan connect`).
- **Feasibility caveat (unchanged):** **capturing** the 4-way handshake needs monitor mode + a deauth,
  which Windows built-in Wi-Fi cannot do — capture is done out-of-band (Linux/Kali + a monitor-mode USB
  adapter), or demonstrated with the sample-handshake generator. Scanning and connecting are fine on
  Windows.
- **Tests:** scan returns live SSIDs; generate handshakes for a dictionary word, a `word+digits`
  password, and a random one — confirm the cracker finds the first two (with rules) and correctly fails
  on the random; verify the `.hc22000` export loads in hashcat; connect to your own hotspot with the
  recovered password and confirm a subnet IP.

### 3.4 Jam toggle that swaps the real message for a forgery
- **Goal:** this is the MITM's **active attack** (§3.2.1): one on/off control that **blocks the Receiver's
  real audio** and lets the MITM **forge as the Sender**, so the Receiver sees/plays **only** the forgery.
  For the forgery to be **accepted as genuine** rather than flagged TAMPERED, the MITM signs as the Sender
  with the Sender's **factored** private key (§3.2.1); without that it still blocks and injects, but the
  Receiver detects the forgery.
- **Files:** `mitm_core.py` (coordinate jam + forge), `arp_spoof.py` (drop-while-relaying), `mitm.py`
  (the toggle + status).
- **Implementation:**
  - **ARP-spoof mode (clean):** the MITM is in the path — jam = **drop the Sender's voice frames** and
    **send the MITM's forged frames** to the Receiver.
  - **Broadcast mode:** flood garbage on the Sender's `msg_id` (corrupts the real one) **and** send the
    forged message, which the MITM already shields from its own flood via `_own_mids`.
  - **Live mode (strongest demo):** jam = stop relaying the Sender's live frames and **stream the
    cloned-voice frames instead** → a seamless *forged live call*; toggle off → the Sender resumes.
- **Tests:** toggle ON → the Receiver plays **only** the forged message; toggle OFF → the Sender's
  message plays again.

### 3.5 Noise-robust speech-to-text
- **Goal:** the Record→text→forge path must transcribe correctly with background noise.
- **Files:** `stt.py` (model + preprocessing); `requirements.txt`.
- **Implementation:** upgrade Whisper `base` → **`faster-whisper` `small`/`medium`** (same accuracy as
  Whisper but faster on CPU), and add **denoise (`noisereduce`/RNNoise) + high-pass + loudness
  normalization + VAD** before transcription. Vosk is a lighter fallback if size matters.
- **Tests:** record phrases at several noise levels; compute **word-error-rate** before vs after; A/B
  `base` → `small` → `small+denoise`.

### 3.6 Voice mimic — train on the sender, or clone from the live stream?
- **Goal:** forge in the Sender's voice, ideally learning the voice from the intercepted call.
- **Feasibility (the key question asked):**
  - **On-the-fly *training* (fine-tune a TTS live during the call): not feasible** — training needs a GPU
    and minutes-to-hours, not real time.
  - **On-the-fly *cloning* (zero-shot from a reference captured live): feasible — essentially what the
    project already does.** XTTS v2 is zero-shot: it clones from a few seconds of reference audio with
    **no training**. Keep a **rolling reference buffer** of the Sender's voice captured from the live
    stream and feed it to XTTS; quality rises with a cleaner/longer reference (3 s rough → 10–30 s good).
  - **Higher-fidelity options:** offline **fine-tune** XTTS on a few minutes of collected Sender audio
    (GPU, one-time), or **RVC** (real-time voice conversion) after a short *offline* training on the
    target voice — i.e. "train once, then live," not "train live."
- **Files:** `voice_mimic.py` (rolling reference from the stream); optional `rvc_convert.py` for the
  high-fidelity mode.
- **Recommendation:** default to **zero-shot cloning with a rolling stream reference** (feasible, no
  training); offer offline fine-tune / RVC as an optional high-quality mode.
- **Update (done):** the live re-voice now also uses **FreeVC direct voice conversion** (audio → audio,
  no STT) as its preferred path when a reference exists, and the voice models use the **GPU** when one is
  present — see **§3.8**.
- **Tests:** clone similarity (subjective + a speaker-similarity score) as reference length grows
  (3/10/30 s); clone from a stream-captured reference; synthesis latency (matters for the live forgery).

### 3.7 Already satisfied — confirm, don't rebuild
- **yafu quadratic sieve breaks RSA:** `factoring.py` + `mitm_core.break_rsa` already factor the 256-bit
  modulus and decrypt (tested: `test_16`, `test_factoring.py`). Keep RSA in the live design so yafu
  always has a target.
- **AI voice mimic:** `voice_mimic.py` (XTTS v2) already clones the Sender's voice (tested: `test_5`).

### 3.8 Direct voice conversion (FreeVC) + GPU acceleration  *(enhancement, done)*
- **Goal:** make the live re-voice (B2) higher-fidelity and, on a GPU, near-real-time.
- **What changed:**
  - **FreeVC voice conversion (audio → audio).** The B2 re-voice loop now **prefers** Coqui **FreeVC**
    when it has a voice reference: it re-voices the sender's **decrypted words directly in the sender's
    voice**, keeping the real words and prosody with **no speech-to-text step** — removing the biggest
    error source (Whisper mis-hearing noisy call audio). It falls back to the transcribe → XTTS clone
    path when FreeVC is unavailable or fails. FreeVC ships in the same `coqui-tts`; added
    `voice_mimic.convert()` / `freevc_available()` and wired `mitm_core._revoice_segment` to try it first.
  - **Automatic GPU use.** Both voice engines (FreeVC and XTTS) load on the **GPU** when a CUDA-enabled
    PyTorch is installed (`voice_mimic._pick_device`; `CS401_DEVICE=cpu|cuda` overrides). CPU-only
    installs are unchanged (device resolves to `cpu`).
- **Measured on the project laptop (NVIDIA T1200, 4 GB):** FreeVC re-voiced a 3.0 s clip in **~0.21 s on
  CUDA** vs **~29.8 s on CPU** (≈140×), peak **~1.5 GB VRAM**; model load ~9–13 s once per session. So on
  CPU FreeVC is a **quality** upgrade only (still offline); **on the GPU it is also a latency upgrade** —
  conversion is no longer the bottleneck, leaving only the few seconds of audio deliberately buffered per
  segment, i.e. **near-real-time re-voicing**.
- **Packaging / running on the GPU:**
  - A **CUDA build of the MITM exe** is produced by building `mitm.spec` from a CUDA venv (torch
    `+cuXXX`); it bundles the CUDA runtime DLLs (adds ~2–3 GB, NVIDIA-only; still falls back to CPU where
    no GPU is present). The Sender/Receiver exes stay lite/portable (they never import torch). `mitm.spec`
    now skips any optional collect target absent from a leaner build env.
  - To **run from source on the GPU**, use a venv whose torch is the CUDA build
    (`pip install torch torchaudio --index-url https://download.pytorch.org/whl/cu124`) plus the app deps
    (`coqui-tts`, `scapy`, `faster-whisper`, `pyttsx3`, `sounddevice`, `pycryptodome`, `primefac`, …);
    FreeVC/XTTS then use the GPU automatically.
- **Tests:** `test_25` (FreeVC preferred when a reference exists; no STT), `test_27` / `test_28` (device
  selection). Full suite **87 tests** green.

---

## 4. Constraints and caveats (for the report)

1. **Wi-Fi handshake capture on Windows is not possible** with built-in adapters (no monitor mode / no
   injection). Capture is out-of-band (Linux + adapter) or demonstrated with the generator; scanning and
   connecting work natively.
2. **Real-time on-the-fly model *training* is not feasible.** The feasible path is zero-shot cloning from
   a rolling reference (no training).
3. **Live streaming changes the cryptanalysis story:** the per-message WAV-header known-plaintext attack
   disappears; removing autokey (§3.1) makes this a non-issue, leaving the RSA/yafu break as the demo.
4. **Per-frame public-key crypto is infeasible;** live mode uses DES+AES **session keys** that RSA wraps,
   which preserves the yafu attack (RSA never encrypts the audio).
5. **The MITM joins *after* call setup, so the session must rekey** — the RSA-wrapped keys are re-sent
   periodically (§3.2.1); without rekeying a late joiner can never obtain the keys to decrypt. Passive
   decryption needs the **Receiver's** factored key; **undetectable** active forgery needs the **Sender's**
   factored key (otherwise the forgery is correctly flagged TAMPERED).

---

## 5. Suggested build order (lowest risk first)

1. ✅ **Remove autokey** (§3.1) — done; autokey deleted, the AI voice-forge now runs off the RSA break
   and is flagged TAMPERED unless the Sender's key is factored.
2. ✅ **Noise-robust STT** (§3.5) — done; Whisper `small` + high-pass/denoise/normalize front-end and a
   faster-whisper backend (built-in VAD) with OpenAI Whisper fallback.
3. ✅ **Wi-Fi scan/crack/connect** (§3.3) — done; `wifi_access.py` (netsh scan/connect) + `wpa_crack.py`
   (WPA2 PMK/PTK/MIC cracker, mutation rules, sample-handshake generator, hashcat `.hc22000` export) +
   a Wi-Fi panel in `mitm.py`. 13 new tests.
4. ✅ **Jam toggle + forge** (§3.4) — done; jam blocks the receiver's real audio, and factoring the
   sender's 256-bit key lets the MITM sign the forgery AS the sender so the receiver accepts it as
   genuine (VERIFIED), not TAMPERED. New `factor_sender_key` + GUI button + `test_27`.
5. ✅ **Voice mimic from the stream** (§3.6) — done; a per-sender rolling voice profile (30 s cap,
   `audio_io.concat_wavs` + `mitm_core` buffer) is accumulated from every cracked message, and the
   forge clones from it. `add_voice_reference()` is stream-agnostic, so §3.2 feeds frames into the
   same profile. New `test_28`/`test_29` + `concat_wavs` test.
6. **Live streaming** (§3.2) — the core change. Done in two phases, added ALONGSIDE the message model
   (not replacing it), so every earlier feature and its tests keep working.
   - ✅ **Phase A (done):** a secure live call, Sender↔Receiver, no MITM. New `live_call.py`
     (`CallSender`/`CallReceiver`), session-key crypto in `crypto_layers` (`seal_rekey`/`open_rekey`,
     `encrypt_frame`/`decrypt_frame` — DES+AES CTR + per-frame HMAC), per-frame UDP frames that ride the
     SAME shared voice channel as messages (UDP 7000), tagged `CS4L` and demultiplexed by the receiver's
     existing `BroadcastListener` (so the call reaches the receiver wherever messages do, no extra port),
     `MicStream`/`JitterPlayer` in `audio_io`, and a "Live call" section in both GUIs. Periodic signed
     rekeying with rolling epochs; jitter buffer tolerates loss. Tests in `test_live.py`.
   - ✅ **Phase B1 (done) — passive interception:** a `CallInterceptor` in `mitm_core` hooks the MITM's
     sniff channel (demux by magic), captures the rekeys, and on "Factor receiver RSA & listen" factors
     the receiver's key
     once (reusing `_fetch_receiver_pubkey`/`_factor_private`), unwraps each epoch's session keys
     (`cl.unwrap_keys` — no signature check, since an eavesdropper doesn't verify authenticity), and
     decrypts + plays the live stream. A "Live call interception" panel in `mitm.py`, an optional
     `call_port` capture sink in `arp_spoof.py` (for a broadcast-dropping hotspot), and 4 tests. **←
     Phase B2 is next.**
   - ✅ **Phase B2 (done) — active attack:** the ARP-spoofer drops the real sender's call frames
     (`call_is_blocking` in the `call_port` branch); the MITM factors the SENDER's key
     (`factor_sender_key_ip`), a `CallForger` mints rekeys signed as the sender (`seal_rekey`) and
     streams CTR frames, and a re-voice driver (`start_forge_live`/`_revoice_loop`/`_revoice_segment`)
     decrypts the real call → STT → clones each segment in the sender's voice (the rolling voice
     profile, seeded from the live call) → streams it, so the receiver hears only a VERIFIED forgery.
     A "Forge live call" control in `mitm.py`; 3 tests. Honest delayed re-voicing, not real-time.
   - ✅ **Enhancement (done):** the re-voice now **prefers FreeVC** direct voice conversion (keeps the
     words/prosody, **no STT**) with the STT→XTTS clone as fallback, and the voice models use the **GPU**
     when present — **near-real-time on the T1200** (§3.8).

> Every plan item is complete: 1–5 and §3.2 (Phase A + B1 + B2), plus the FreeVC / GPU enhancement
> (§3.8). The whole upgrade is implemented.

---

## 6. Consolidated test plan

| Area | Key tests |
|---|---|
| Autokey removal | full-mode end-to-end passes; no autokey references remain |
| Live streaming | sub-second latency; 5–20 % frame loss still plays; 60 s call continuity; session-key setup |
| Crypto under streaming | DES+AES stream under session keys; periodic rekey tagged by `key_epoch`; each frame independently decryptable despite loss |
| Late-join MITM | joins mid-call, captures a rekey → factors Receiver key → decrypts from that epoch (passive); factors Sender key → signs a forged session the Receiver accepts as genuine (active); without the Sender key the forgery is flagged TAMPERED |
| Wi-Fi | scan lists SSIDs; crack finds weak/patterned but not random passwords; `.hc22000` export; connect gets IP |
| Jam toggle | ON → Receiver gets only the forgery; OFF → Sender resumes |
| STT | word-error-rate drops with denoise + bigger model across noise levels |
| Voice mimic | similarity vs reference length; clone from stream reference; synthesis latency |
| Regression | the ~52 existing tests (minus autokey) still pass; yafu factoring + forgery detection intact |

> Academic use only. The weak link (256-bit RSA) and the attacker capabilities exist to be demonstrated
> for the cryptanalysis component of the project.
