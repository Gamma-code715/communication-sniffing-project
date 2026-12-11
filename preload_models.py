"""Preload the MITM's AI voice models before a demo, so the first attack doesn't stall on a model
download or load.

Run it once on the attack laptop (ideally while still online): it downloads Whisper (speech-to-text)
and Coqui XTTS v2 + FreeVC (voice clone / live re-voice) into the local cache and loads each one once
to confirm it works. After this the models are cached on disk and load in seconds, even offline, and
the MITM also warms them again in the background when it starts.

    python preload_models.py                         # auto device (GPU if a CUDA torch is installed)
    set CS401_DEVICE=cpu && python preload_models.py  # force CPU
    set CS401_VOICE=pyttsx3 && python preload_models.py  # skip Coqui (simple offline voice only)

It uses the same code paths the MITM uses, so whatever this loads is exactly what the app reuses.
"""
from __future__ import annotations

import time

import stt
import voice_mimic


def _log(msg, level="info"):
    print(msg)


def main() -> int:
    dev = voice_mimic._pick_device()
    print(f"CS401 model preload - device: {dev.upper()}  "
          f"(set CS401_DEVICE=cpu or cuda to override)\n")
    t0 = time.time()

    print("[1/2] Whisper (speech-to-text) ...")
    try:
        backend = stt.warm_up(_log)
        print(f"      ready: {backend} backend, model '{stt.MODEL_NAME}'.\n")
    except Exception as exc:
        print(f"      SKIPPED ({exc}); install faster-whisper or openai-whisper for the "
              f"record -> text forge.\n")

    print("[2/2] Coqui voice models (XTTS clone + FreeVC re-voice) ...")
    loaded = voice_mimic.warm_up(_log)
    if loaded:
        print(f"      ready: {', '.join(loaded)} on {voice_mimic.LAST_DEVICE.upper()}.\n")
    else:
        print("      none loaded (Coqui not installed, or forced to the pyttsx3 fallback).\n")

    print(f"Done in {time.time() - t0:.1f}s. The models are cached now; the apps will load them "
          f"quickly from here on.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
