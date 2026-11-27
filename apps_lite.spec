# -*- mode: python ; coding: utf-8 -*-
# Builds the two lightweight apps (Sender, Receiver) as single-file .exe.
# They never import the voice/torch stack, so we exclude it to stay small.
from PyInstaller.utils.hooks import collect_submodules

HEAVY_EXCLUDES = [
    "torch", "torchaudio", "torchvision", "torchcodec",
    "TTS", "trainer", "transformers", "pyttsx3", "comtypes",
    "matplotlib", "pandas", "scipy", "IPython", "pytest",
]

HIDDEN = collect_submodules("Crypto")

def analysis(script):
    return Analysis(
        [script],
        pathex=[],
        binaries=[],
        datas=[],
        hiddenimports=HIDDEN + ["sounddevice", "numpy"],
        excludes=HEAVY_EXCLUDES,
        noarchive=False,
    )

sender_a = analysis("sender.py")
receiver_a = analysis("receiver.py")

sender_pyz = PYZ(sender_a.pure)
receiver_pyz = PYZ(receiver_a.pure)

sender_exe = EXE(
    sender_pyz, sender_a.scripts, sender_a.binaries, sender_a.datas, [],
    name="CS401-Sender", console=False, upx=False,
)
receiver_exe = EXE(
    receiver_pyz, receiver_a.scripts, receiver_a.binaries, receiver_a.datas, [],
    name="CS401-Receiver", console=False, upx=False,
)
