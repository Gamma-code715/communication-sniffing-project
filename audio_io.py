"""
audio_io.py - microphone recording, WAV packing and playback (sounddevice + numpy).
"""

from __future__ import annotations

import io
import time
import wave

import numpy as np

try:
    import sounddevice as sd
    SD_ERROR = None
except Exception as exc:  # no PortAudio / no audio device: tests still run
    sd = None
    SD_ERROR = exc

DEFAULT_RATE = 44100


def _require_sd():
    """The sounddevice module, or a clear error if audio is unavailable."""
    if sd is None:
        raise RuntimeError(f"sounddevice is not available: {SD_ERROR}")
    return sd


# ---------------------------------------------------------------------------
# WAV helpers
# ---------------------------------------------------------------------------
def pcm_to_wav(pcm: bytes, rate: int, channels: int = 1, sampwidth: int = 2) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(int(rate))
        wf.writeframes(pcm)
    return buf.getvalue()


def wav_info(wav_bytes: bytes) -> dict:
    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
        n, rate = wf.getnframes(), wf.getframerate()
        return {"rate": rate, "channels": wf.getnchannels(),
                "sampwidth": wf.getsampwidth(), "frames": n,
                "seconds": n / float(rate) if rate else 0.0}


def downsample_wav(wav_bytes: bytes, target_rate: int = 8000) -> bytes:
    """Resample a PCM WAV down to target_rate mono, so a long (e.g. 60 s) voice
    message fits far fewer UDP datagrams: 44.1 kHz -> 8 kHz is ~5.5x less data,
    which is the difference between a message that crosses this broadcast channel
    and one the access point drops. No-op if already at or below target_rate.

    A short moving average before decimation knocks down the worst aliasing;
    speech energy sits below 4 kHz, so 8 kHz stays clearly intelligible. numpy
    only - scipy is excluded from the packaged apps. The standard 44-byte PCM
    header is preserved so the decoded audio stays a valid WAV."""
    arr, rate = wav_to_array(wav_bytes)
    if rate <= target_rate:
        return wav_bytes
    x = arr.mean(axis=1) if arr.ndim > 1 else arr          # mix down to mono
    x = x.astype(np.float64)
    if x.size == 0:
        return pcm_to_wav(b"", target_rate)
    ratio = rate / float(target_rate)
    w = int(ratio)
    if w > 1:
        x = np.convolve(x, np.ones(w) / w, mode="same")    # cheap anti-alias low-pass
    idx = np.arange(int(x.size / ratio)) * ratio
    lo = np.floor(idx).astype(int)
    hi = np.minimum(lo + 1, x.size - 1)
    y = x[lo] * (1 - (idx - lo)) + x[hi] * (idx - lo)      # linear interpolation
    pcm = np.clip(np.round(y), -32768, 32767).astype(np.int16)
    return pcm_to_wav(pcm.tobytes(), target_rate)


def concat_wavs(wavs, target_rate: int = 16000) -> bytes:
    """Join several WAV clips (any rate/channels) into one mono WAV at target_rate. Used to build
    the MITM's rolling voice-reference from several captured messages: a longer, cleaner reference
    makes a better clone. Each clip is mixed to mono and linearly resampled to target_rate (up or
    down). Numpy only, so it also works in the packaged apps."""
    out = []
    for w in wavs:
        arr, rate = wav_to_array(w)
        x = (arr.mean(axis=1) if arr.ndim > 1 else arr).astype(np.float64)
        if x.size == 0:
            continue
        if rate != target_rate:
            n_new = max(1, int(round(x.size * target_rate / float(rate))))
            x = np.interp(np.linspace(0, x.size - 1, n_new),
                          np.linspace(0, x.size - 1, x.size), x)
        out.append(np.clip(np.round(x), -32768, 32767).astype(np.int16))
    if not out:
        return pcm_to_wav(b"", target_rate)
    return pcm_to_wav(np.concatenate(out).tobytes(), target_rate)


def bleep_sections(wav_bytes: bytes, n_sections: int = 3, bleep_hz: float = 1000.0,
                   seconds: float = 0.6, volume: float = 0.22) -> bytes:
    """Replace a few evenly spaced sections of a recording with a short tone (a
    censor 'bleep'), at a modest volume. The MITM uses this to show, audibly, at
    the receiver exactly which parts of a decrypted message it altered - the rest
    of the voice still plays, and the whole message is still flagged TAMPERED by
    the signature. Returns a WAV at the same rate and length as the input."""
    arr, rate = wav_to_array(wav_bytes)
    x = (arr.mean(axis=1) if arr.ndim > 1 else arr).astype(np.int16).copy()
    seg = int(seconds * rate)
    if seg <= 0 or x.size == 0:
        return pcm_to_wav(x.tobytes(), rate)
    t = np.arange(seg) / rate
    tone = (np.sin(2 * np.pi * bleep_hz * t) * volume * 32767).astype(np.int16)
    for k in range(max(1, n_sections)):
        center = int((k + 1) * x.size / (max(1, n_sections) + 1))
        start = min(max(0, center - seg // 2), max(0, x.size - seg))
        end = min(start + seg, x.size)
        x[start:end] = tone[:end - start]
    return pcm_to_wav(x.tobytes(), rate)


def wav_to_array(wav_bytes: bytes):
    with wave.open(io.BytesIO(wav_bytes), "rb") as wf:
        rate, ch, sw = wf.getframerate(), wf.getnchannels(), wf.getsampwidth()
        raw = wf.readframes(wf.getnframes())
    dtype = {1: np.uint8, 2: np.int16, 4: np.int32}.get(sw)
    if dtype is None:
        raise ValueError(f"unsupported sample width {sw}")
    arr = np.frombuffer(raw, dtype=dtype)
    if sw == 1:
        arr = (arr.astype(np.int16) - 128) * 256
    arr = arr.reshape(-1, ch) if ch > 1 else arr
    return arr, rate


def load_wav_file(path) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    wav_info(data)  # raises if it isn't a PCM WAV
    return data


def make_tone(seconds: float = 3.0, rate: int = DEFAULT_RATE,
              freqs=(440.0, 660.0), switch_every: float = 0.5, volume: float = 0.4) -> bytes:
    """Synthetic test signal: alternates between tones (a 'siren')."""
    t = np.arange(int(seconds * rate)) / rate
    idx = (t // switch_every).astype(int) % len(freqs)
    f = np.asarray(freqs)[idx]
    phase = 2 * np.pi * np.cumsum(f) / rate
    pcm = (np.sin(phase) * volume * 32767).astype(np.int16)
    return pcm_to_wav(pcm.tobytes(), rate)


def bytes_as_noise_wav(data: bytes, rate: int = DEFAULT_RATE, volume: float = 0.25) -> bytes:
    """Interprets arbitrary bytes (e.g. ciphertext) as 16-bit PCM - i.e. what an
    eavesdropper 'hears' if they try to play the intercepted traffic."""
    data = data[: len(data) // 2 * 2]
    arr = (np.frombuffer(data, dtype=np.int16).astype(np.float32) * volume).astype(np.int16)
    return pcm_to_wav(arr.tobytes(), rate)


# ---------------------------------------------------------------------------
# Playback
# ---------------------------------------------------------------------------
def play_wav(wav_bytes: bytes, volume: float = 1.0) -> float:
    """Starts non-blocking playback; returns duration in seconds."""
    snd = _require_sd()
    arr, rate = wav_to_array(wav_bytes)
    if volume != 1.0:
        arr = (arr.astype(np.float32) * volume).astype(arr.dtype)
    snd.stop()
    snd.play(arr, rate)
    return len(arr) / float(rate)


def stop_playback() -> None:
    if sd is not None:
        sd.stop()


# ---------------------------------------------------------------------------
# Recording (start/stop, any length)
# ---------------------------------------------------------------------------
class Recorder:
    def __init__(self):
        self._stream = None
        self._chunks = []
        self._t0 = 0.0
        self.rate = DEFAULT_RATE

    @property
    def recording(self) -> bool:
        return self._stream is not None

    @property
    def elapsed(self) -> float:
        return time.time() - self._t0 if self.recording else 0.0

    def start(self) -> None:
        snd = _require_sd()
        try:
            self.rate = int(snd.query_devices(kind="input")["default_samplerate"])
        except Exception:
            self.rate = DEFAULT_RATE
        self._chunks = []
        self._stream = snd.InputStream(samplerate=self.rate, channels=1, dtype="int16",
                                      callback=self._callback)
        self._stream.start()
        self._t0 = time.time()

    def _callback(self, indata, _frames, _time, _status):
        self._chunks.append(indata.copy())

    def stop(self) -> bytes:
        """Stops recording and returns the take as WAV bytes."""
        stream, self._stream = self._stream, None
        if stream is not None:
            stream.stop()
            stream.close()
        if not self._chunks:
            raise RuntimeError("nothing was recorded (check the microphone)")
        pcm = np.concatenate(self._chunks).astype(np.int16).tobytes()
        return pcm_to_wav(pcm, self.rate)
