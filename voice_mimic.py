"""
voice_mimic.py (project v2) - the MITM's voice forgery.

The attack it supports: after breaking a full-mode message (factoring the weak
256-bit RSA), the MITM has a sample of the sender's real voice. It then types a NEW
sentence and produces a fake "voice message from the sender".

Two engines, tried in this order:
  1. Coqui XTTS v2 (if installed): a real zero-shot VOICE CLONE - it speaks the
     text in the sender's voice from the recovered sample. ~1.8 GB model,
     downloaded on first use, runs on CPU (slow) or a GPU. Non-commercial
     licence (see the README). Install is optional:  pip install coqui-tts
  2. pyttsx3 + pitch shift (fallback): the offline Windows voice nudged toward
     the sender's pitch. Always available, but a simulation, not a clone.

`mimic()` picks the best available engine and falls back automatically, so the
app runs with or without the big model. `LAST_ENGINE` names what it used.

`convert()` is a different tool for the LIVE re-voice attack: Coqui FreeVC voice
conversion (audio -> audio) re-voices EXISTING speech in a target voice, keeping
the words and prosody with no transcription. It ships in the same coqui-tts. The
MITM prefers it over mimic() when it has a voice reference.

Both engines run on the GPU automatically when a CUDA-enabled PyTorch is installed
(`_pick_device`); on the usual CPU-only install they run on the CPU. Set
CS401_DEVICE=cpu or cuda to force one. On the T1200 benchmark FreeVC re-voiced a
3 s clip in ~0.2 s (vs ~30 s on the CPU) - the GPU turns the offline re-voice into
a near-real-time one.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import re
import tempfile
from pathlib import Path

import numpy as np

import audio_io

LAST_ENGINE = ""
LAST_DEVICE = ""        # "cuda" or "cpu": the device the last model load used


def _pick_device() -> str:
    """'cuda' when a CUDA-enabled PyTorch sees a GPU, else 'cpu'. CS401_DEVICE overrides
    it ('cpu' or 'cuda'). On the usual CPU-only torch this is 'cpu' and nothing changes;
    with a CUDA torch the models run on the GPU, where FreeVC re-voices a clip in a
    fraction of real time instead of ~10x slower than real time on the CPU."""
    override = os.environ.get("CS401_DEVICE", "").strip().lower()
    if override in ("cpu", "cuda"):
        return override
    try:
        torch = importlib.import_module("torch")       # dynamic: torch ships with the optional voice stack
        return "cuda" if torch.cuda.is_available() else "cpu"
    except Exception:
        return "cpu"


# ---- fallback engine: pyttsx3 (Windows SAPI5) ----
try:
    import pyttsx3
    TTS_AVAILABLE = True
    TTS_ERROR = ""
except Exception as exc:          # pyttsx3 or its COM backend missing
    pyttsx3 = None
    TTS_AVAILABLE = False
    TTS_ERROR = str(exc)

# ---- primary engine: Coqui XTTS v2 (optional) ----
# XTTS is under the non-commercial Coqui Public Model License. This env var
# accepts it so the first-run download does not block on a console prompt;
# the README says so plainly. Academic use only.
os.environ.setdefault("COQUI_TOS_AGREED", "1")
_XTTS_MODEL = "tts_models/multilingual/multi-dataset/xtts_v2"
_xtts = None
_xtts_present: bool | None = None

# XTTS's audio backend (torchcodec) needs FFmpeg's shared libraries. If a build
# has been placed here, add it to this process's DLL search path so the native
# loader finds avcodec-*.dll etc. without changing the system PATH.
_FFMPEG_BIN = Path.home() / ".cs401_voice" / "ffmpeg" / "bin"


def _ensure_ffmpeg() -> None:
    if _FFMPEG_BIN.is_dir():
        os.environ["PATH"] = str(_FFMPEG_BIN) + os.pathsep + os.environ.get("PATH", "")
        try:
            os.add_dll_directory(str(_FFMPEG_BIN))   # Windows native DLL resolution
        except (AttributeError, OSError):
            pass


_ensure_ffmpeg()


def xtts_available() -> bool:
    """True only if XTTS and its whole backend really import. Tried once and
    cached; a run-time failure still falls back (see mimic).
    Set CS401_VOICE=pyttsx3 to force the simple fallback (also used by tests)."""
    global _xtts_present
    if os.environ.get("CS401_VOICE", "").lower() == "pyttsx3":
        return False
    if _xtts_present is None:
        if importlib.util.find_spec("TTS") is None:
            _xtts_present = False
        else:
            try:                                   # authoritative: the real import
                importlib.import_module("TTS.api")
                _xtts_present = True
            except Exception:
                _xtts_present = False
    return _xtts_present


def _load_xtts(log):
    global _xtts, LAST_DEVICE
    if _xtts is None:
        dev = _pick_device()
        LAST_DEVICE = dev
        log(f"  Loading Coqui XTTS v2 on {dev.upper()} (the first run downloads ~1.8 GB) ...", "step")
        api = importlib.import_module("TTS.api")       # dynamic: XTTS is optional
        _xtts = api.TTS(_XTTS_MODEL, progress_bar=False).to(dev)
    return _xtts


# ---- voice CONVERSION engine: Coqui FreeVC (audio -> audio, no text) ----
# Unlike XTTS (text -> speech), FreeVC re-voices EXISTING audio in a target voice, keeping the words
# and prosody and skipping speech-to-text entirely. It ships inside the same coqui-tts package, runs
# on CPU, and is used by the MITM's live re-voice attack (mitm_core) when a voice reference is known.
_FREEVC_MODEL = "voice_conversion_models/multilingual/vctk/freevc24"
_freevc = None
_freevc_present: bool | None = None


def freevc_available() -> bool:
    """True if Coqui FreeVC can be used (coqui-tts installed and not forced off). Cached."""
    global _freevc_present
    if os.environ.get("CS401_VOICE", "").lower() == "pyttsx3":
        return False
    if _freevc_present is None:
        _freevc_present = importlib.util.find_spec("TTS") is not None
    return _freevc_present


def _load_freevc(log):
    global _freevc, LAST_DEVICE
    if _freevc is None:
        dev = _pick_device()
        LAST_DEVICE = dev
        log(f"  Loading Coqui FreeVC on {dev.upper()} (first run downloads the model) ...", "step")
        api = importlib.import_module("TTS.api")
        _freevc = api.TTS(_FREEVC_MODEL, progress_bar=False).to(dev)
    return _freevc


def warm_up(log=None) -> list[str]:
    """Load the Coqui voice models now (downloading them once if needed) so the first forge in a demo
    doesn't stall on a model load. Warms XTTS v2 (text -> cloned voice) and FreeVC (live re-voice);
    skips whatever is not installed or is forced off (CS401_VOICE=pyttsx3). Returns the engines loaded."""
    log = log or (lambda *a, **k: None)
    loaded: list[str] = []
    if xtts_available():
        try:
            _load_xtts(log)
            loaded.append("XTTS v2")
        except Exception as exc:
            log(f"  XTTS preload failed ({exc}); the forge will fall back to pyttsx3.", "warn")
    if freevc_available():
        try:
            _load_freevc(log)
            loaded.append("FreeVC")
        except Exception as exc:
            log(f"  FreeVC preload failed ({exc}); live re-voice will fall back to transcribe + clone.", "warn")
    if not loaded:
        log("  Coqui not installed or forced off (CS401_VOICE=pyttsx3); using the pyttsx3 voice.", "info")
    return loaded


def convert(source_wav: bytes, reference_wav: bytes, log=None) -> bytes:
    """Re-voice `source_wav` in the voice of `reference_wav` (audio -> audio, no transcription) with
    FreeVC. Returns the converted WAV bytes; sets LAST_ENGINE. Runs on CPU."""
    global LAST_ENGINE
    log = log or (lambda *a, **k: None)
    model = _load_freevc(log)
    with tempfile.TemporaryDirectory() as d:
        src, ref, out = Path(d) / "src.wav", Path(d) / "ref.wav", Path(d) / "out.wav"
        src.write_bytes(source_wav)
        ref.write_bytes(reference_wav)
        model.voice_conversion_to_file(source_wav=str(src), target_wav=str(ref), file_path=str(out))
        LAST_ENGINE = "FreeVC (voice conversion)"
        return out.read_bytes()


def _normalise_tts_text(text: str) -> str:
    """XTTS clips the end of a sentence that has no final punctuation, and can
    stop early on a long one. Collapse whitespace and make sure every sentence
    ends in . ! or ? so the model speaks the whole thing."""
    text = " ".join(text.split())
    if text and text[-1] not in ".!?":
        text += "."
    return text


_ABBREV = {"mr", "mrs", "ms", "dr", "st", "sr", "jr", "vs", "etc", "prof", "inc", "no"}


def _split_sentences(text: str) -> list[str]:
    """Split text into sentences on . ! ? so XTTS speaks each one in full. We do
    this ourselves instead of XTTS's own split_sentences=True, because XTTS's
    splitter imports Spacy - a heavy dependency that is painful to bundle into a
    standalone .exe. We split only before a capital letter or digit, and merge a
    fragment back when it ends in a common abbreviation, so "Mr. Smith" and the
    like are not chopped in two."""
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z0-9])", text)
    out: list[str] = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        prev = re.search(r"([A-Za-z]+)[.!?]+$", out[-1]) if out else None
        if prev and prev.group(1).lower() in _ABBREV:
            out[-1] = out[-1] + " " + part              # keep "Mr." with the next word
        else:
            out.append(part)
    return out or [text]


def _clone_xtts(text: str, reference_wav: bytes, language: str, log) -> bytes:
    model = _load_xtts(log)
    sentences = _split_sentences(_normalise_tts_text(text))
    with tempfile.TemporaryDirectory() as d:
        ref = Path(d) / "reference.wav"
        ref.write_bytes(reference_wav)
        pieces, rate = [], 24000
        for i, sentence in enumerate(sentences):
            out = Path(d) / f"part_{i}.wav"
            # split_sentences=False: we already split, and this avoids XTTS's Spacy path.
            model.tts_to_file(text=sentence, speaker_wav=str(ref), language=language,
                              file_path=str(out), split_sentences=False)
            arr, rate = audio_io.wav_to_array(out.read_bytes())
            pieces.append(np.asarray(arr, dtype=np.int16).reshape(-1))
        full = np.concatenate(pieces) if pieces else np.zeros(1, dtype=np.int16)
        return audio_io.pcm_to_wav(full.tobytes(), rate)


# ---------------------------------------------------------------------------
# Pitch tools (used by the fallback)
# ---------------------------------------------------------------------------
def estimate_pitch(wav_bytes: bytes, fmin: int = 70, fmax: int = 400):
    """Average speaking pitch (Hz) by autocorrelation, or None if unvoiced."""
    arr, rate = audio_io.wav_to_array(wav_bytes)
    x = np.asarray(arr, dtype=np.float64).reshape(-1)
    x = x[: rate * 2]                           # first 2 seconds is plenty
    if x.size < rate // 10 or x.std() < 50:
        return None
    x = x - x.mean()
    corr = np.correlate(x, x, "full")[x.size - 1:]
    lo, hi = rate // fmax, min(rate // fmin, corr.size - 1)
    if hi <= lo:
        return None
    lag = lo + int(np.argmax(corr[lo:hi]))
    return rate / lag if lag else None


def _resample_pitch(arr: np.ndarray, factor: float) -> np.ndarray:
    """Shift pitch by `factor` (>1 = higher) by resampling. Tempo changes too;
    that is acceptable for this simulation."""
    n = arr.size
    new_n = max(1, int(round(n / factor)))
    src = np.linspace(0, n - 1, n)
    dst = np.linspace(0, n - 1, new_n)
    return np.interp(dst, src, arr.astype(np.float64)).astype(np.int16)


def synthesize(text: str, voice_index: int = 0) -> bytes:
    """Speak `text` with a Windows voice and return it as WAV bytes (fallback)."""
    if not TTS_AVAILABLE or pyttsx3 is None:
        raise RuntimeError(f"text-to-speech is not available: {TTS_ERROR}")
    engine = pyttsx3.init()
    got = engine.getProperty("voices")
    voices = list(got) if isinstance(got, (list, tuple)) else []
    if voices:
        engine.setProperty("voice", voices[voice_index % len(voices)].id)
    fd, path = tempfile.mkstemp(prefix="cs401_tts_", suffix=".wav")
    os.close(fd)
    try:
        engine.save_to_file(text, path)
        engine.runAndWait()
        return Path(path).read_bytes()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _mimic_pyttsx3(text: str, reference_wav: bytes | None, voice_index: int) -> bytes:
    tts = synthesize(text, voice_index)
    arr, rate = audio_io.wav_to_array(tts)
    arr = np.asarray(arr, dtype=np.int16).reshape(-1)
    if reference_wav:
        f_tts, f_ref = estimate_pitch(tts), estimate_pitch(reference_wav)
        if f_tts and f_ref:
            factor = float(np.clip(f_ref / f_tts, 0.7, 1.5))
            arr = _resample_pitch(arr, factor)
    return audio_io.pcm_to_wav(arr.tobytes(), rate)


def mimic(text: str, reference_wav: bytes | None = None, voice_index: int = 0,
          language: str = "en", log=None) -> bytes:
    """Produce a fake voice saying `text`, cloning `reference_wav` when possible.

    Prefers the Coqui XTTS v2 clone; falls back to pyttsx3 + a pitch shift.
    """
    global LAST_ENGINE
    log = log or (lambda *a, **k: None)
    if reference_wav and xtts_available():
        try:
            out = _clone_xtts(text, reference_wav, language, log)
            LAST_ENGINE = "Coqui XTTS v2 (voice clone)"
            return out
        except Exception as exc:
            log(f"  XTTS failed ({exc}); using the simple pyttsx3 voice instead.", "warn")
    out = _mimic_pyttsx3(text, reference_wav, voice_index)
    LAST_ENGINE = "pyttsx3 + pitch shift (simulation)"
    return out
