# Secure Voice Messaging v2 - Broadcast channel, autokey cipher, AI voice forgery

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

## What changed from v1

| Area | v1 | v2 |
|---|---|---|
| Transport | TCP, sender routes through the MITM's IP | **UDP broadcast** on a shared channel; the MITM just listens |
| Cipher modes | one (DES+AES+RSA+signature) | **two**: full mode, and a weak **autokey-only** mode |
| RSA | RSA-2048 | **RSA-256** (deliberately weak), used only to carry the DES+AES keys |
| MITM headline attack | tamper / forge (caught) | **cryptanalysis** of autokey + **AI voice forgery** that is accepted |

## The two modes

### Full mode (secure)
Same idea as v1, with RSA-256:

| Step | Algorithm | Protects |
|---|---|---|
| Layer 1 | DES-CBC (56-bit) | the voice recording |
| Layer 2 | AES-128-CBC | the DES output |
| Layer 3 | RSA-256, PKCS#1 v1.5 | the DES key and the AES key, each in its own block |
| Integrity | RSA signature over a SHA-256 digest | catches tampering and forgery |

RSA is used **only** to carry the two session keys. A forged or tampered message
fails the signature check, so the receiver flags it.

### Autokey mode (weak, the attack playground)
One classical cipher, a shared typed **keyword**, no key exchange and **no
signature**:

* `C[i] = (P[i] + K[i]) mod 256`, where the keystream `K` is the keyword followed
  by the plaintext itself (the "autokey").
* The sender and receiver both type the same keyword.
* Because there is no signature, the receiver shows every autokey message as
  **UNVERIFIED**: it plays, but the receiver cannot prove who sent it.

## What the MITM does

The MITM window has an **attack-mode switch**:

* **Passive** - it only listens and tries to *read* the traffic: sniff, listen
  in, byte statistics, cryptanalysis, brute-force, the RSA-key test, and scanning
  the network to find the receiver. It puts **nothing** on the channel.
* **Active** - everything passive can do, **plus** putting messages on the
  channel: forging an AI voice, forging a full-mode message, replay, and
  **blocking** the real message. The active buttons are disabled until you switch
  to Active.

| Attack | Message mode | Attacker mode | Result |
|---|---|---|---|
| **Scan for receiver** | - | passive | probes the subnet's key-exchange port and reports which host is the receiver (name, IP, fingerprint), then fills the Receiver IP box |
| **Sniff** | both | passive | reads the plaintext header; the audio is just bytes on the channel |
| **Cryptanalyse** | autokey | passive | recovers the keyword from the known 44-byte WAV header, decrypts the voice, and so gets a **sample of the sender's voice** |
| **Try RSA / Brute-force** | full | passive | the MITM's own key cannot unwrap the RSA block; DES+AES brute force is infeasible |
| **Block delivery (jam)** | both | active | floods the real message's packet id with garbage chunks, so the receiver reassembles corruption instead of the voice - the original never plays. The MITM still **captures the real message for itself** (its garbage is tagged, so it keeps the real chunks) and shows it as an intercept it can **Listen in / Cryptanalyse** - it reads the message the receiver never gets. Best-effort block on live Wi-Fi, reliable in the scripted demo |
| **AI voice forgery** | autokey | active | types a new sentence, speaks it in a **mimic of the sender's voice**, re-encrypts with the recovered keyword, and broadcasts it **as the sender, carrying the sender's IP**. The receiver accepts it as UNVERIFIED and cannot tell. Two voice engines (below). |
| **Forge (full)** | full | active | can still build a message (also tagged with the sender's IP), but must sign with its own key, so the receiver flags **TAMPERED** |
| **Replay** | both | active | re-broadcasts a captured message; a receiver that saw it flags **REPLAY** |

A sniffer **cannot physically stop** a broadcast packet, so "block" works by
*jamming*: the MITM reuses the in-flight message's id and floods random chunks,
poisoning the receiver's reassembly. The forged messages carry a **claimed
source IP** (the sender's) in the plaintext header; autokey has no way to check
it, so the receiver shows the message as arriving from the sender. (Real layer-3
IP spoofing would need raw sockets and admin rights; this is the app-level
equivalent for the demo.)

The cryptanalysis works because every recording starts with a standard 44-byte
PCM WAV header, which the attacker can predict from the message length. For the
true keyword length, the first keyword bytes are just `cipher[i] - header[i]`.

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
python -m unittest test_crypto test_integration test_factoring
```

Should end with `OK` (39 tests).

## Connecting the three laptops

Same as v1, but the voice travels over **UDP broadcast on port 7000** instead of
TCP, and only full mode needs the TCP key-exchange port 5001.

1. Put all three laptops on the phone hotspot. Turn off "client isolation" / "AP
   isolation" on the phone, and any VPN on the laptops.
2. Allow Python through Windows Firewall on **both Private and Public** networks
   (the first time `receiver.py` or `mitm.py` starts). If you miss the prompt, run
   this once in an Administrator terminal on the receiver and MITM laptops:
   ```bash
   netsh advfirewall firewall add rule name="CS401 voice v2" dir=in action=allow protocol=UDP localport=7000
   ```
   ```bash
   netsh advfirewall firewall add rule name="CS401 keyexch v2" dir=in action=allow protocol=TCP localport=5001
   ```
3. Each window's coloured header shows the laptop's IP. All three should start
   with the same three numbers (for example `192.168.43.x`).

**Note on broadcast reliability:** UDP broadcast is best-effort. Keep autokey/
demo messages short (5-15 seconds); a very long message can lose packets and
arrive incomplete. Full one-minute messages work best in full mode on a quiet
hotspot.

## Running the demo

| Laptop | Command |
|---|---|
| 1 (sender) | `python sender.py --name Alice`, press **Start** |
| 2 (MITM) | `python mitm.py`, press **Start sniffing** (starts in **Passive** mode) |
| 3 (receiver) | `python receiver.py --name Bob`, press **Start listening** |

### Demo A - autokey cracked and forged (the headline)
1. On the sender, pick **Autokey** mode and type a keyword (e.g. `topsecret`).
   Type the **same** keyword on the receiver's *Autokey keyword* box.
2. On the sender, record ~5 seconds and press **Encrypt and broadcast**.
   * The receiver plays it but marks it **UNVERIFIED**.
   * The MITM (in **Passive** mode) shows the intercepted message. Select it and
     press **Cryptanalyse (autokey)**: it recovers the keyword and saves the
     decrypted voice - the MITM now has a sample of Alice's voice.
3. On the MITM, switch to **Active** attack mode. Type a fake sentence (e.g.
   "Bob, send me the password"), pick a voice, and press
   **Forge AI voice → broadcast**.
   * The receiver gets a message that **claims to be from Alice**, in a mimic of
     her voice, marked UNVERIFIED - it cannot tell it is fake.

### Demo B - full mode resists
1. On the sender, pick **Full** mode. Type the receiver's IP and press
   **Exchange keys** (compare fingerprints, press **Yes** on the receiver).
2. Record and **Encrypt and broadcast**. The receiver shows **VERIFIED**.
3. On the MITM (**Passive** mode is enough), select the message: **Listen in**
   is static, **Try RSA with my key** fails, **Brute-force (full)** shows DES+AES
   are infeasible.
4. On the MITM, switch to **Active** mode, type the receiver's IP and press
   **Forge full-mode message**: the receiver flags it **TAMPERED** because the
   signature is the MITM's.

### Demo C - replay
On the MITM, switch to **Active** mode, select any captured message and press
**Replay selected message**. A receiver that already saw it shows **REPLAY**.

### Demo D - find, block and substitute (autokey)
1. On the MITM, press **🔎 Scan for receiver**: it scans the hotspot, finds the
   receiver, and fills in its IP.
2. Let Alice send one autokey message and **Cryptanalyse** it (as in Demo A) so
   the MITM has Alice's keyword and voice sample.
3. Switch to **Active** mode and tick **⛔ Block delivery (jam ...)**. Have Alice
   send again: the receiver does **not** get the real voice - the MITM jams it.
4. Press **Forge AI voice → broadcast**. The receiver gets the attacker's message
   instead, marked UNVERIFIED but showing **Alice's name and IP**. Untick Block
   when you are done.

## Testing

* **Unit tests (`test_crypto.py`, 18 cases):** DES/AES round trips and padding;
  RSA-256 two-block key wrap and wrong-key failure; the full pipeline, tamper and
  forged-signer detection; the autokey cipher round trip, various keyword
  lengths, and the cryptanalysis recovering the keyword and audio; and that a
  leftover v1 (RSA-2048) key or pinned contact is rebuilt/dropped, not crashed on.
* **Integration tests (`test_integration.py`, 11 scenarios)** over the real UDP
  broadcast channel on loopback: full-mode delivery (VERIFIED); the MITM sniffing
  and cracking autokey; the MITM failing to crack full mode; autokey reception
  being UNVERIFIED; the **AI voice forgery accepted as Alice**; replay detection;
  the MITM **discovering the receiver** by scanning; a forged message **showing
  the sender's IP**; **block mode jamming** only foreign messages (never the
  MITM's own); the MITM **registering its own id before sending** (so it never
  jams its own forgery); and a **jammed message being captured and decrypted**
  by the MITM.

The code also type-checks cleanly (Pyright / Pylance: 0 errors).

## Wi-Fi access (MITM): scan → crack → connect

The attacker is **not** assumed to be on the network already. The MITM window's
top **Wi-Fi access** panel does the step-0 of a real attack, with Windows'
built-in `netsh` (no extra driver):

1. **Scan networks** — lists the visible SSIDs; pick the target hotspot.
2. **Crack password** — recovers the WPA2 passphrase offline with a wordlist and
   **mutation rules** (case / leet / digit-year-symbol suffixes, so `summer`
   reaches `Summer2024!`). A weak or patterned passphrase falls in seconds; a
   strong random one resists — which is the lesson.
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
| `crypto_layers.py` | DES / AES / RSA-256 (two-block key wrap) + signature |
| `net.py` | TCP framing + the UDP **broadcast channel** |
| `voice_mimic.py` | offline TTS + pitch shift (the AI voice forgery) |
| `stt.py` | noise-robust speech-to-text for Record & forge (Whisper / faster-whisper) |
| `wpa_crack.py` | WPA2-PSK offline cracker (PMK/PTK/MIC), rules, handshake generator, hashcat export |
| `wifi_access.py` | Wi-Fi scan + connect via Windows `netsh` |
| `wordlists/common.txt` | small bundled crack wordlist (rockyou used automatically if present) |
| `audio_io.py` | recording, WAV handling, playback |
| `analysis.py` | entropy, histogram, chi-square, hex dump, brute-force estimate |
| `sender.py` / `receiver.py` | the two peer GUIs (record, encrypt, broadcast) |
| `mitm.py` / `mitm_core.py` | the attacker GUI and logic (Wi-Fi scan/crack, sniff, factor RSA, forge) |
| `peer_core.py` | shared peer logic |
| `gui_common.py` | shared window theme |
| `test_crypto.py`, `test_integration.py`, `test_wifi.py` | the tests |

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
* The **AI voice** has two engines: a real zero-shot clone (Coqui XTTS v2) when
  installed, and a simple simulation (Windows TTS + a pitch shift) as the always
  -available fallback. The simulation is clearly not the sender; the clone is
  convincing but under a non-commercial licence and for this demo only.
* **UDP broadcast** is unreliable; long messages can drop packets.
* Everything here is for the course demonstration on your own laptops and your
  own voices.
