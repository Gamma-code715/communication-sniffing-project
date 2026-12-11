# Secure Voice Messaging v2 - Broadcast channel, RSA-256 cryptanalysis, live-call interception, AI voice forgery

Three laptops on one phone hotspot. The voice message is **broadcast** onto the
Wi-Fi, so the receiver and the man-in-the-middle (MITM) both pick it up just by
listening. The MITM is **not** a hop in the route - it sniffs the shared channel.

```
                     UDP broadcast on the hotspot (port 7000)
 Sender (Alice) ───────────────┬───────────────► Receiver (Bob)
   sender.py                   │                   receiver.py
                               └──────────────► MITM (sniffs + injects)
                                                   mitm.py
   \___ one-time RSA key exchange over TCP 5001 (full mode only) ___/
```

The same UDP 7000 channel also carries a **live call** (real-time voice) in full mode,
with session keys re-keyed every few seconds. The MITM can factor the receiver's key to
**listen in live**, bank the sender's voice while it listens, and **forge the call in the
sender's voice** - re-voicing the sender's own words, or speaking typed text even while the
real sender is silent. Where the hotspot drops broadcast, the MITM gets the traffic by
**ARP-spoofing** itself into the path instead.

## What changed from v1

| Area | v1 | v2 |
|---|---|---|
| Transport | TCP, sender routes through the MITM's IP | **UDP broadcast** on a shared channel; the MITM just listens (or ARP-spoofs in) |
| Messaging | store-and-forward clips only | clips **plus a real-time live call** |
| RSA | RSA-2048 | **RSA-256**, deliberately weak, used only to carry the DES+AES keys - the cryptanalysis target |
| MITM headline attack | tamper / forge (caught) | **factor the 256-bit RSA** to read the traffic and clone the voice, then factor the *sender's* key to forge a message or call the receiver accepts as genuine |

## The cryptography (one mode: full)

v2 has a **single** secure mode - there is no weak "autokey" mode any more (it was
removed). Every message, and every live-call rekey, is protected the same way:

| Step | Algorithm | Protects |
|---|---|---|
| Layer 1 | DES-CBC (56-bit) | the voice recording |
| Layer 2 | AES-128-CBC | the DES output |
| Layer 3 | RSA-256, PKCS#1 v1.5 | the DES key and the AES key, each in its own block |
| Integrity | RSA signature over a SHA-256 digest | catches tampering and forgery |

The design is sound; **two primitives are deliberately undersized so the report has
something to break**:

* **RSA-256** - a 256-bit modulus can be *factored* on a laptop in seconds (yafu),
  which recovers the private key and unwraps the DES+AES session keys. A real
  2048-bit key could not be. This is the single cryptanalysis break, for both stored
  messages and the live call.
* **The signature** - a 256-bit key cannot hold a standard signature scheme, so it is
  a raw RSA signature over a truncated 64-bit digest: academic strength only.

DES and AES themselves are **not** the weak point (brute-forcing their combined keyspace
is infeasible, ~2^183 keys); the weakness is entirely the **key size** of the RSA that
carries them.

## What the MITM does

The MITM window has an **attack-mode switch**:

* **Passive** - it only listens and tries to *read* the traffic: sniff, listen in,
  byte statistics, the RSA-key test, the brute-force reality check, **factoring the
  256-bit RSA to decrypt**, scanning the network to find the receiver (or the
  sender), and **listening in on a live call** after factoring the receiver's key.
  It puts **nothing** on the channel.
* **Active** - everything passive can do, **plus** putting traffic on the channel:
  forging an AI voice as the sender, forging/tampering a message, replay,
  **blocking** the real message, and **forging the live call** in the sender's
  voice. The active buttons are disabled until you switch to Active.

(The two paths - broadcast sniffing and ARP-spoof interception - are covered in
*Connecting the three laptops* and the ARP section below; on a hotspot that drops
broadcast you start ARP-spoof first so the MITM is in the path.)

| Attack | Attacker mode | Result |
|---|---|---|
| **Scan for receiver / sender** | passive | probes the subnet's key-exchange port and reports which host is the receiver/sender (name, IP, fingerprint), filling the IP box |
| **Sniff** | passive | reads the plaintext header; the audio is just ciphertext on the channel |
| **Try RSA / Brute-force** | passive | shows the dead ends - the MITM's own key cannot unwrap the RSA block, and DES+AES brute force is infeasible (~2^183 keys) |
| **Factor RSA-256 & decrypt** | passive | fetches the receiver's public key, **factors the 256-bit modulus** (yafu, seconds), rebuilds the private key, unwraps the session keys and **decrypts the voice** - so it also gets a **sample of the sender's voice** |
| **Block delivery (jam)** | active | floods the real message's packet id with garbage chunks so the receiver reassembles corruption, while the MITM **keeps the real chunks for itself** (its garbage is tagged) and shows the message as an intercept it can **Listen in / Factor**. Best-effort on live Wi-Fi; on an ARP-spoof path it simply drops the relay |
| **AI voice forgery** | active | types a new sentence, speaks it in a **clone of the sender's voice** (from the factored audio), re-seals it with the receiver's real key and broadcasts it **as the sender, carrying the sender's IP**. Signed with the MITM's own key it is flagged **TAMPERED**; once the **sender's** key is also factored it is signed as the sender and accepted **VERIFIED** |
| **Forge (full) / Tamper** | active | re-sends the recovered audio (forge), or the audio with sections replaced by an audible bleep (tamper); flagged **TAMPERED** unless the sender's key is factored |
| **Replay** | active | re-broadcasts a captured message; a receiver that saw it flags **REPLAY** |

A sniffer **cannot physically stop** a broadcast packet, so "block" works by
*jamming*: the MITM reuses the in-flight message's id and floods random chunks,
poisoning the receiver's reassembly (on an ARP-spoof path it just drops the relay).
Forged messages carry a **claimed source IP** (the sender's) in the plaintext
header, but that is cosmetic: the receiver trusts the **signature, not the IP**.
(Real layer-3 IP spoofing would need raw sockets and admin rights; this is the
app-level equivalent for the demo.)

## Live call interception

Full mode also supports a **real-time call** (`live_call.py`): short audio frames
(DES+AES-CTR + a per-frame MAC) ride UDP 7000, and the session keys are **re-keyed every
few seconds** in a signed, RSA-wrapped rekey block (an SRTP-style rolling key). Messages and
the call share the one channel, demuxed by a frame magic.

| Live-call attack | Attacker mode | Result |
|---|---|---|
| **Factor receiver RSA & listen** | passive | factors the receiver's 256-bit key, unwraps each epoch's session keys, and **decrypts the call live**. While listening it also **banks the sender's voice** into a profile and saves a copy to disk. |
| **Forge live call (re-voice)** | active | factors the **sender's** key too, jams the real sender (needs ARP-spoof in-path), and streams the sender's **own decrypted words** back in a clone of their voice (FreeVC, no transcription). The receiver verifies the rekeys against the pinned key and accepts the call as **VERIFIED**. |
| **Speak in sender's voice** | active | types a sentence and streams it in the sender's **captured** voice into the forged call - so the MITM can put words in the sender's mouth **even while the real sender is silent**. |

Because the voice profile is banked just by listening (and saved to the MITM folder), the
clone works even after the sender stops talking, and survives a restart.

## Installation (each laptop, Windows, Python 3.10+)

```bash
pip install -r requirements.txt
```

This adds **pyttsx3** (the always-available offline fallback voice). The dark
"Cryptographic Signal Lab" UI is pure standard-library tkinter/ttk - no UI
dependency to install. Everything else matches v1.

**Optional - real voice cloning (Coqui XTTS v2).** For the convincing forgery
that actually clones the sender's voice, also install:

```bash
pip install coqui-tts[codec] torchaudio
```

The `[codec]` extra and `torchaudio` are the audio backend XTTS needs on recent
PyTorch. On PyTorch >= 2.9 that backend (torchcodec) also needs FFmpeg's
**shared** libraries. Put a shared FFmpeg build's `bin` folder (the one holding
`avcodec-*.dll` etc.) at `%USERPROFILE%\.cs401_voice\ffmpeg\bin` and the app adds
it to the DLL path automatically - no system PATH change. Get a shared win64
build from <https://github.com/BtbN/FFmpeg-Builds> (an asset named
`...win64-gpl-shared...zip`; torchcodec supports FFmpeg 4-9). Note: a plain
`winget install ffmpeg` is a *static* build with no DLLs and does **not** work.

The MITM then uses XTTS automatically, and falls back to pyttsx3 if any part is
missing. Notes:
* The first forgery downloads the ~1.8 GB model and is slow; later ones are
  faster. A GPU helps a lot; CPU works but takes seconds per sentence.
* XTTS is under the **non-commercial Coqui Public Model License**. The app sets
  `COQUI_TOS_AGREED=1` to accept it for this academic use; if you would rather
  not, don't install it and the pyttsx3 fallback is used.
* To force the simple fallback without uninstalling XTTS (e.g. for a quick demo
  or on a slow laptop), set the environment variable `CS401_VOICE=pyttsx3`.
* XTTS targets Python 3.10-3.12; it can work on 3.13 with `torchaudio` +
  `torchcodec` (the `[codec]` extra), as here, but that combination is less
  tested. If anything fails to import, the fallback is used automatically.

**GPU acceleration.** Both Coqui engines (XTTS clone and FreeVC voice conversion) and
OpenAI Whisper run on an **NVIDIA GPU automatically** when a CUDA-enabled PyTorch is
installed (`voice_mimic._pick_device`); on the usual CPU-only install they run on the CPU
unchanged. On the project's T1200, FreeVC re-voices a 3 s clip in ~0.2 s on the GPU vs ~30 s
on the CPU, which turns the live re-voice into a near-real-time one. Force a device with
`CS401_DEVICE=cpu` or `CS401_DEVICE=cuda`.

**Preloading the models (recommended before a demo).** The first use of Whisper and Coqui
downloads and loads them (~1.8 GB for XTTS), which stalls the first attack. Run this once on
the attack laptop while still online:

```bash
python preload_models.py
```

It downloads and loads Whisper + XTTS + FreeVC into the local cache and confirms they work,
so the apps then load them in seconds (offline too). The MITM also **warms the models in the
background at startup**, so after a preload they are ready by the time you attack; set
`CS401_NO_WARMUP=1` to skip that.

**Optional - noise-robust speech-to-text (Record & forge).** The MITM's
*Record & forge* turns a sentence you speak into text, then re-voices it as the
sender. The transcriber prefers **faster-whisper** (same accuracy as Whisper,
faster on CPU, with a built-in voice-activity filter) and falls back to
**OpenAI Whisper** (which reuses the torch XTTS already pulls in):

```bash
pip install faster-whisper noisereduce
```

* `noisereduce` is optional spectral denoising; without it a numpy high-pass and
  loudness normalization still clean up the take. (Both `noisereduce` and its
  scipy backend are excluded from the packaged apps, so there the numpy clean-up
  runs alone.)
* The model is **`small`** by default (better with background noise than the old
  `base`). Set `CS401_STT_MODEL=medium` for best accuracy, or `base` on a slow
  laptop. It downloads once on first use and is offline afterwards.
* If neither transcriber is installed, the rest of the MITM still runs; only
  *Record & forge* needs it.

**Optional - fast RSA-256 factoring (yafu).** The MITM's **Factor RSA-256 &
decrypt** attack cracks the weak 256-bit modulus to recover the DES+AES keys.
By default it uses **yafu** (Yet Another Factoring Utility), a native tool that
factors a 256-bit key in well under a minute; without it, the pure-Python
fallback only handles small keys (<= 160 bits), so a real 256-bit demo needs
yafu. Download a prebuilt binary from <https://github.com/bbuhrow/yafu/releases>
(the latest release's **Assets**). The Windows build is named per-CPU -
`yafu-windows-avx2.exe` works on nearly any CPU since 2015, and
`yafu-windows-avx512ifma.exe` is fastest on 11th-gen Intel / newer. Make it
findable one of three ways:

* set the `YAFU_PATH` environment variable to the binary's full path, **or**
* drop the `.exe` in the project's `tools/` folder (any name starting with
  `yafu` is found automatically - no renaming), **or**
* put it on your system `PATH`.

If yafu is missing, the Factor button raises a clear error telling you where to
put it. (yafu is a standalone download, not a `pip` package, which is why it is
not in `requirements.txt`.)

```bash
python -m unittest test_crypto test_integration test_factoring test_wifi test_live
```

Should end with `OK` (95 tests).

## Connecting the three laptops

Same as v1, but the voice travels over **UDP broadcast on port 7000** instead of
TCP, with a one-time **TCP key exchange on port 5001** (full mode is the only mode,
so the key exchange always runs).

1. Put all three laptops on the phone hotspot. Turn off "client isolation" / "AP
   isolation" on the phone, and any VPN on the laptops.
2. Allow Python through Windows Firewall on **both Private and Public** networks
   (the first time `receiver.py` or `mitm.py` starts). The simplest way is to
   right-click **`ALLOW_FIREWALL.bat` → Run as administrator** on each laptop (it
   adds the UDP 7000 + TCP 5001 rules; `REMOVE_FIREWALL.bat` removes them). Or run
   this once in an Administrator terminal on the sender, receiver and MITM laptops:
   ```bash
   netsh advfirewall firewall add rule name="CS401 voice v2" dir=in action=allow protocol=UDP localport=7000
   ```
   ```bash
   netsh advfirewall firewall add rule name="CS401 keyexch v2" dir=in action=allow protocol=TCP localport=5001
   ```
3. Each window's coloured header shows the laptop's IP. All three should start
   with the same three numbers (for example `192.168.43.x`).

**Note on broadcast reliability:** UDP broadcast is best-effort. Keep demo messages
short (5-15 seconds); a very long message can lose packets and arrive incomplete.
Full one-minute messages work best on a quiet hotspot (and the unicast fallback
helps a lot).

## Running the demo

| Laptop | Command |
|---|---|
| 1 (sender) | `python sender.py --name Alice`, press **Start** |
| 2 (MITM) | `python mitm.py`, press **Start sniffing** (starts in **Passive** mode) |
| 3 (receiver) | `python receiver.py --name Bob`, press **Start listening** |

### Demo A - reading a message by factoring RSA-256 (the headline)
1. On the sender, type the receiver's IP and press **Exchange keys** (compare
   fingerprints, press **Yes** on the receiver).
2. Record ~5 seconds and **Encrypt and broadcast**. The receiver shows **VERIFIED**.
3. On the MITM (**Passive** mode): select the intercept. **Listen in** is static and
   **Try RSA with my key** / **Brute-force** show the dead ends. Then press
   **Factor RSA-256 & decrypt**: it fetches the receiver's public key, factors the
   256-bit modulus in seconds, decrypts the voice, and now has a **sample of Alice's
   voice**.

### Demo B - forgery caught, then accepted once the sender's key falls
1. With a message broken as in Demo A, switch the MITM to **Active** mode, type a fake
   sentence (e.g. "Bob, send me the password"), pick a voice, and press **Forge AI
   voice → broadcast**.
   * Signed with the MITM's own key, the receiver plays it but flags it **TAMPERED** -
     breaking *confidentiality* did not let the MITM impersonate Alice.
2. Now press **Factor sender's RSA** (pointed at the sender's IP) and forge again.
   * The forgery is now signed **as Alice** with her factored key, so the receiver
     accepts it as **VERIFIED** - the same undersized-key flaw that broke secrecy now
     breaks authenticity too. That contrast is the thesis.

### Demo C - replay
On the MITM, switch to **Active** mode, select any captured message and press
**Replay selected message**. A receiver that already saw it shows **REPLAY**.

### Demo D - find, block and substitute
1. On the MITM, press **🔎 Scan for receiver**: it scans the hotspot, finds the
   receiver, and fills in its IP.
2. Let Alice send one message and break it (Demo A), then **Factor sender's RSA**
   (Demo B) so the MITM has Alice's voice sample and can sign as her.
3. Switch to **Active** mode and tick **⛔ Block delivery (jam ...)**. Have Alice
   send again: the receiver does **not** get the real voice - the MITM jams it.
4. Press **Forge AI voice → broadcast**. The receiver gets the attacker's message
   instead, **VERIFIED** and showing **Alice's name and IP**. Untick Block when done.

### Demo E - live call: listen in, then forge (full mode)
1. On the sender and receiver, exchange keys (as in Demo A), then on the sender start a
   **live call**. The receiver hears it; the MITM shows a live call detected.
2. On the MITM, type the receiver's IP (or **Scan for receiver**) and press **Factor
   receiver RSA & listen**: it factors the key and **plays the "private" call live**, while
   quietly **banking Alice's voice** (a `voice_<sender>.wav` appears in the MITM folder).
3. Switch to **Active** mode. On a broadcast-dropping hotspot start **ARP-spoof** first
   (so the real sender can actually be jammed). Press **Forge live call**: it factors the
   sender's key and streams Alice's own words back in her cloned voice - the receiver hears
   only the forgery, marked **VERIFIED**.
4. Type a sentence in **Say as sender** and press **Speak in sender's voice**: Alice "says"
   it in her own voice **even while the real Alice is silent**.

## Testing

* **Unit tests (`test_crypto.py`, 18 cases):** DES/AES round trips and padding;
  RSA-256 two-block key wrap and wrong-key failure; the full seal→open pipeline,
  tamper and forged-signer detection; ciphertext looks random; the 8 kHz downsample
  stays usable and the bleep edits audio in place; and that a leftover v1 (RSA-2048)
  key or pinned contact is rebuilt/dropped, not crashed on.
* **Factoring tests (`test_factoring.py`, 5 cases):** parsing yafu's output into the two
  primes, the Pollard-rho fallback on a small semiprime, and a clean error on a large key
  with no yafu.
* **Wi-Fi tests (`test_wifi.py`, 15 cases):** WPA2 PMK/PTK/MIC derivation, the handshake
  generator, wordlist + mutation rules, the hashcat-style mask/brute-force mode, and the
  `.hc22000` export/import.
* **Live-call tests (`test_live.py`, 32 cases):** the session-key rekey and per-frame
  CTR+MAC crypto, the datagram transport and jitter buffer, the MITM capturing rekeys and
  **factoring the receiver's key to decrypt the call live**, a forged call accepted as the
  sender (VERIFIED), the FreeVC/STT re-voice driver, **banking the sender's voice just by
  listening** (and saving a copy), **speaking typed text in the captured voice**, and the
  GPU/CPU device selection.
* **Integration tests (`test_integration.py`, 25 scenarios)** over the real UDP
  broadcast channel on loopback: full-mode delivery (VERIFIED); the MITM **passively
  failing to read** full mode, then **factoring RSA-256 and decrypting**; a full
  forge / tamper flagged **TAMPERED** yet still playable; the **AI-voice forgery
  accepted as Alice once the sender's key is factored** (VERIFIED); replay detection;
  a message for another recipient not falsely tampered; the MITM **discovering the
  receiver** by scanning; a forged message **showing the sender's IP**; **block mode
  jamming** only foreign messages (never the MITM's own); the MITM **registering its
  own id before sending** (so it never jams its own forgery); the **long message
  pacing per burst and reassembling**; and a **jammed message being captured and
  decrypted** by the MITM.

The code also type-checks cleanly (Pyright / Pylance: 0 errors).

## Wi-Fi access (MITM): scan → crack → connect

The attacker is **not** assumed to be on the network already. The MITM window's
top **Wi-Fi access** panel does the step-0 of a real attack, with Windows'
built-in `netsh` (no extra driver):

1. **Scan networks** — lists the visible SSIDs; pick the target hotspot.
2. **Crack password** — recovers the WPA2 passphrase offline with a wordlist and
   **mutation rules** (case / leet / digit-year-symbol suffixes, so `summer`
   reaches `Summer2024!`), or a **mask / brute-force mode** (hashcat-style
   `?l?u?d?s?a` patterns) for short structured passwords. A weak or patterned
   passphrase falls in seconds; a strong random one resists — which is the lesson.
3. **Connect** — joins the hotspot with the recovered password (or type it into
   Windows by hand), after which you can **Start sniffing** / ARP-spoof.

**Why a *generated* handshake.** Cracking needs a WPA2 four-way handshake, and
**Windows cannot capture one** (that needs Linux + monitor mode + a deauth). So
the demo builds a *valid* handshake from your own hotspot's SSID + passphrase —
exactly what the AP and client would exchange — and then cracks it, which shows
the whole attack end to end without special hardware. **Export .hc22000** writes
the handshake in hashcat's format so the identical crack can run on a GPU
(`hashcat -m 22000 handshake.hc22000 wordlist.txt`).

**Wordlist.** A small list ships in `wordlists/common.txt`. For a real run, drop
**rockyou** at `%USERPROFILE%\.cs401_voice\wordlists\rockyou.txt` and it is used
automatically (kept out of the repo and the packaged app for size). The crypto is
standard-library only (`hashlib` PBKDF2 → PRF-512 → EAPOL MIC); no new dependency.

> Academic use only — run the scan/crack/connect against **your own** hotspot.

## Files

| File | Purpose |
|---|---|
| `crypto_layers.py` | DES / AES / RSA-256 (two-block key wrap) + signature, and the live-call session-key / per-frame CTR+MAC crypto |
| `net.py` | TCP framing + the UDP **broadcast channel** |
| `live_call.py` | the real-time call: signed RSA-wrapped rekeys + CTR audio frames + jitter buffer |
| `arp_spoof.py` | ARP-spoof interception for hotspots that drop broadcast (npcap + admin) |
| `factoring.py` | RSA-256 factoring (yafu native sieve, Pollard-rho fallback) |
| `voice_mimic.py` | AI voice: Coqui XTTS clone + FreeVC re-voice (GPU-aware) + pyttsx3/pitch fallback |
| `stt.py` | noise-robust speech-to-text for Record & forge and the live re-voice (Whisper / faster-whisper) |
| `preload_models.py` | preloads Whisper + Coqui into the cache before a demo (also warmed at MITM startup) |
| `wpa_crack.py` | WPA2-PSK offline cracker (PMK/PTK/MIC), rules, mask/brute-force, handshake generator, hashcat export |
| `wifi_access.py` | Wi-Fi scan + connect via Windows `netsh` |
| `wordlists/common.txt` | small bundled crack wordlist (rockyou used automatically if present) |
| `audio_io.py` | recording, WAV handling, playback, jitter player |
| `analysis.py` | entropy, histogram, chi-square, hex dump, brute-force estimate |
| `sender.py` / `receiver.py` | the two peer GUIs (record, encrypt, broadcast, live call) |
| `mitm.py` / `mitm_core.py` | the attacker GUI and logic (Wi-Fi scan/crack, sniff, ARP-spoof, factor RSA, forge, live-call intercept + forge) |
| `peer_core.py` | shared peer logic |
| `gui_common.py` | shared window theme |
| `ALLOW_FIREWALL.bat` / `REMOVE_FIREWALL.bat` | open / remove the UDP 7000 + TCP 5001 firewall rules (run as admin) |
| `test_crypto.py`, `test_integration.py`, `test_factoring.py`, `test_wifi.py`, `test_live.py` | the tests (95 total) |

## Limitations to discuss in the report (academic use only)

* **RSA-256** is far too small to be secure: a 256-bit modulus can be factored
  offline in minutes with standard tools. It is used here only as a weak,
  report-friendly key carrier, like single DES. It cannot hold a standard
  signature, so the full-mode signature is a raw RSA signature over a truncated
  64-bit digest - also academic strength only.
* **Wi-Fi password crack** is an offline dictionary attack on a WPA2 handshake.
  Windows cannot capture a handshake (that needs Linux + monitor mode), so the
  demo generates a valid handshake from your own hotspot's SSID + passphrase and
  then recovers it with a wordlist + rules; a strong random passphrase resists.
  Run it only against your own network.
* The **AI voice** has engines in order of quality: a real zero-shot clone (Coqui
  XTTS v2) and FreeVC voice conversion when installed, and a simple simulation
  (Windows TTS + a pitch shift) as the always-available fallback. The simulation is
  clearly not the sender; the clone/conversion is convincing but under a
  non-commercial licence and for this demo only.
* The **live-call forge** relies on the same two deliberately weak primitives as the
  message forge (256-bit RSA for reading and for signing as the sender); against
  real-size keys it would not work. The MITM banking and re-using the sender's voice
  from an intercepted call is exactly why a weak key carrier is dangerous - but it is
  demonstrated only on your own voices, in a private hotspot, for the report.
* **UDP broadcast** is unreliable; long messages can drop packets.
* Everything here is for the course demonstration on your own laptops and your
  own voices.
