# -*- mode: python ; coding: utf-8 -*-
# Builds the two lightweight apps (Sender, Receiver) as one-folder apps (onedir).
# One-folder, NOT one-file: a single-file exe re-extracts itself to %TEMP% on every
# launch, and on a cramped or antivirus-locked disk that extraction can corrupt a
# compressed module, crashing at startup with a zlib "Error -3" in a runtime hook.
# A one-folder app runs its files in place, so there is no per-launch extraction.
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
    sender_pyz, sender_a.scripts, [], exclude_binaries=True,
    name="CS401-Sender", console=False, upx=False,
)
sender_coll = COLLECT(sender_exe, sender_a.binaries, sender_a.datas, upx=False, name="CS401-Sender")

receiver_exe = EXE(
    receiver_pyz, receiver_a.scripts, [], exclude_binaries=True,
    name="CS401-Receiver", console=False, upx=False,
)
receiver_coll = COLLECT(receiver_exe, receiver_a.binaries, receiver_a.datas, upx=False, name="CS401-Receiver")
