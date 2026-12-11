"""Speech-to-text for the MITM's record -> text -> AI-voice forge (noise-robust).

The attacker records a sentence in their OWN voice; this turns it into text; that text
is then spoken in the SENDER's cloned voice (voice_mimic) and sent.

Noise robustness (the professor's note: "the STT misreads speech with even a little
background noise"):
  * a **bigger model** - Whisper `small` instead of `base` (set CS401_STT_MODEL to
    override, e.g. `medium` for best accuracy or `base` on a slow laptop);
  * a **clean-up front-end** before transcription - a numpy high-pass that strips DC /
    low rumble (always on), optional `noisereduce` spectral denoise, and loudness
    normalization so quiet takes aren't lost;
  * **VAD** - when the faster-whisper backend is present its built-in voice-activity
    filter drops silence/noise-only spans.

Backend: prefer **faster-whisper** (CTranslate2, same accuracy as Whisper, faster on
CPU, built-in VAD) when it is installed; otherwise fall back to **OpenAI Whisper**,
which reuses the torch the MITM already bundles. Either model is imported lazily and
cached, and downloads once on first use (offline afterwards). The rest of the MITM runs
without either installed.
"""
from __future__ import annotations

import importlib
import importlib.util
import os
import threading

import numpy as np

import audio_io

MODEL_NAME = os.environ.get("CS401_STT_MODEL", "small")   # base -> small for noise; "medium" = best
_model = None
_backend: str | None = None                                # "faster" | "openai"
_load_lock = threading.Lock()


def _build_model():
    """Prefer faster-whisper (CTranslate2, built-in VAD) when installed; otherwise fall
    back to OpenAI Whisper, which reuses the torch the MITM already bundles. The optional
    backend is imported dynamically so Pylance doesn't flag it when it isn't installed."""
    try:
        if importlib.util.find_spec("faster_whisper") is not None:
            WhisperModel = importlib.import_module("faster_whisper").WhisperModel
            return WhisperModel(MODEL_NAME, device="cpu", compute_type="int8"), "faster"
    except Exception:
        pass                                               # fall through to OpenAI Whisper
    import whisper
    return whisper.load_model(MODEL_NAME), "openai"


def _load():
    global _model, _backend
    if _model is None:                                     # double-checked lock: load at most once
        with _load_lock:
            if _model is None:
                _model, _backend = _build_model()
    return _model, _backend


def warm_up(log=None) -> str:
    """Load the Whisper model now (downloading it once if needed) so the first transcription in a demo
    is instant instead of stalling on a model load. Returns the backend name ('faster' or 'openai')."""
    log = log or (lambda *a, **k: None)
    log(f"  Loading Whisper '{MODEL_NAME}' for speech-to-text (first run downloads it) ...", "step")
    _m, backend = _load()
    log(f"  Whisper ready ({backend} backend, model '{MODEL_NAME}').", "ok")
    return backend or ""


def _highpass(x: np.ndarray, rate: int, cutoff: float = 80.0) -> np.ndarray:
    """Strip DC offset and low-frequency rumble (mains hum, handling thumps, HVAC) that
    sit below speech. Numpy only - high-pass = signal minus its moving average - so it
    runs even in the packaged apps, where scipy is excluded."""
    w = int(rate / cutoff)
    if w <= 1 or x.size <= w:
        return x
    low = np.convolve(x, np.ones(w) / w, mode="same")      # low-pass (the rumble)
    return (x - low).astype(np.float32)


def _denoise(x: np.ndarray, rate: int) -> np.ndarray:
    """Spectral-gating denoise with `noisereduce` when it is installed; otherwise a
    no-op (the high-pass + normalization still help). Kept optional so neither it nor
    scipy becomes a hard dependency of the packaged MITM."""
    if importlib.util.find_spec("noisereduce") is None:    # optional; dynamic import keeps Pylance clean
        return x
    try:
        nr = importlib.import_module("noisereduce")
        return nr.reduce_noise(y=x, sr=rate, stationary=False).astype(np.float32)
    except Exception:
        return x


def _normalize(x: np.ndarray, target_rms: float = 0.1) -> np.ndarray:
    """Loudness-normalize to a target RMS so a quiet recording isn't transcribed as
    silence, with a peak guard so we never clip past full scale."""
    rms = float(np.sqrt(np.mean(x * x)))
    if rms > 1e-6:
        x = x * (target_rms / rms)
    peak = float(np.max(np.abs(x))) if x.size else 0.0
    if peak > 1.0:
        x = x / peak
    return x.astype(np.float32)


def _preprocess(audio: np.ndarray, rate: int = 16000) -> np.ndarray:
    """Clean the mic take before transcription: high-pass -> denoise -> normalize."""
    audio = _highpass(audio, rate)
    audio = _denoise(audio, rate)
    audio = _normalize(audio)
    return audio


def _decode(model, backend: str | None, audio: np.ndarray) -> str:
    """Run the loaded model on a mono 16 kHz float32 clip and return the text. The
    faster-whisper backend yields segments (+ built-in VAD); OpenAI Whisper (and the
    unit-test stub) returns a result dict."""
    if backend == "faster":
        segments, _info = model.transcribe(
            audio, language="en", beam_size=5, vad_filter=True,
            condition_on_previous_text=False)              # no carry-over -> less noise hallucination
        return " ".join(seg.text.strip() for seg in segments).strip()
    result = model.transcribe(audio, language="en", fp16=False,     # fp16=False: CPU
                              condition_on_previous_text=False)
    return (result.get("text") or "").strip()


def transcribe(wav_bytes: bytes) -> str:
    """Recorded WAV -> recognised text ('' if nothing is recognised). Whisper wants mono
    float32 at 16 kHz, so resample the take down to 16 kHz, clean it up, then decode."""
    arr, _rate = audio_io.wav_to_array(audio_io.downsample_wav(wav_bytes, 16000))
    mono = arr.mean(axis=1) if arr.ndim > 1 else arr
    audio = mono.astype(np.float32) / 32768.0
    if audio.size == 0:
        return ""
    audio = _preprocess(audio, 16000)
    model, backend = _load()
    return _decode(model, backend, audio)
