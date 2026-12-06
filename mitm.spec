# -*- mode: python ; coding: utf-8 -*-
# Builds the MITM interceptor as a one-folder app (CS401-MITM\CS401-MITM.exe).
# One-folder, not one-file: torch is too big to unpack to %TEMP% on every launch.
# Bundles the full Coqui XTTS v2 / torch voice-clone stack plus the FFmpeg DLLs
# torchcodec needs. The ~1.8 GB XTTS model still downloads on first run.
import glob
import os
from PyInstaller.utils.hooks import collect_all, collect_submodules

datas, binaries, hiddenimports = [], [], []
# torch/XTTS core, plus the per-language helpers XTTS's tokenizer imports at module
# load (ko_speech_tools carries data files; num2words carries locale data). Spacy is
# deliberately NOT here: voice_mimic splits sentences itself and calls XTTS with
# split_sentences=False, so XTTS never takes its Spacy path.
# "scapy" is here for the ARP-spoof interception (arp_spoof.py). It still needs the
# npcap driver installed on the MITM at runtime; scapy alone cannot send/sniff L2.
# "whisper" (+ tiktoken) is the speech-to-text for Record & forge; it reuses torch and
# downloads its ~75 MB model on first use, like XTTS.
def _collect(pkg):
    d, b, h = collect_all(pkg)
    datas.extend(d)
    binaries.extend(b)
    hiddenimports.extend(h)

# Required: the MITM cannot run without these, so a failure here must FAIL the build loudly
# (not silently ship an exe that launches and then dies the first time voice features load).
for pkg in ("torch", "torchaudio", "TTS"):
    _collect(pkg)

# Optional extras: skip any that are absent from a leaner build env (e.g. a CUDA venv).
for pkg in ("torchcodec", "trainer", "ko_speech_tools", "num2words",
            "tokenizers", "scapy", "whisper", "tiktoken"):
    try:
        _collect(pkg)
    except Exception as exc:
        print(f"[mitm.spec] skipping optional package {pkg!r}: {exc}")

hiddenimports += collect_submodules("Crypto")
hiddenimports += collect_submodules("primefac")   # lazy import in factoring.py (RSA fallback)
hiddenimports += [
    "numpy", "sounddevice",
    "pyttsx3", "pyttsx3.drivers", "pyttsx3.drivers.sapi5", "comtypes",
    "voice_mimic", "TTS.api",
]

# The yafu factoring tool, shipped in tools/, so "Factor RSA-256 & decrypt" works
# from the exe with no extra download. The avx2 build runs on any CPU since ~2015.
_yafu = os.path.join(os.path.dirname(os.path.abspath(SPEC)), "tools", "yafu-windows-avx2.exe")
if os.path.isfile(_yafu):
    datas.append((_yafu, "tools"))

# The bundled WPA wordlist for the Wi-Fi crack (wpa_crack.bundled_wordlist reads it beside the
# module). rockyou, if the user drops it in ~/.cs401_voice/wordlists/, is loaded at runtime.
_wordlist = os.path.join(os.path.dirname(os.path.abspath(SPEC)), "wordlists", "common.txt")
if os.path.isfile(_wordlist):
    datas.append((_wordlist, "wordlists"))

# FFmpeg shared libs (torchcodec backend) -> bundle into an ffmpeg\ subfolder.
_ffmpeg = os.path.join(os.path.expanduser("~"), ".cs401_voice", "ffmpeg", "bin")
for _dll in glob.glob(os.path.join(_ffmpeg, "*.dll")):
    binaries.append((_dll, "ffmpeg"))

a = Analysis(
    ["mitm.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    runtime_hooks=["rthook_ffmpeg.py"],
    excludes=["torchvision", "matplotlib", "pandas", "pytest", "IPython"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [], exclude_binaries=True,
    name="CS401-MITM", console=False, upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, upx=False, name="CS401-MITM")
