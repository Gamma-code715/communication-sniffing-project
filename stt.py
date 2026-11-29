"""Speech-to-text for the MITM's record -> text -> AI-voice forge, using OpenAI Whisper.

The attacker records a sentence in their OWN voice; Whisper turns it into text; that text
is then spoken in the SENDER's cloned voice (voice_mimic) and sent. Whisper is imported
lazily and the model is cached. The 'base' model (~75 MB) downloads on first use and is
offline after that. It reuses the torch the MITM already bundles.
"""
from __future__ import annotations

import threading

import numpy as np

import audio_io

MODEL_NAME = "base"
_model = None
_load_lock = threading.Lock()


def _load():
    global _model
    if _model is None:                       # double-checked lock: load the model at most once
        with _load_lock:
            if _model is None:
                import whisper
                _model = whisper.load_model(MODEL_NAME)
    return _model


def transcribe(wav_bytes: bytes) -> str:
    """Recorded WAV -> recognised text (''. if nothing is recognised). Whisper wants mono
    float32 at 16 kHz, so resample the take down to 16 kHz first."""
    arr, _rate = audio_io.wav_to_array(audio_io.downsample_wav(wav_bytes, 16000))
    mono = arr.mean(axis=1) if arr.ndim > 1 else arr
    audio = mono.astype(np.float32) / 32768.0
    if audio.size == 0:
        return ""
    result = _load().transcribe(audio, fp16=False)        # fp16=False: CPU
    return (result.get("text") or "").strip()
