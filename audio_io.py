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
