"""
audio_io.py - microphone recording, WAV packing and playback (sounddevice + numpy).
"""

from __future__ import annotations

import io
import threading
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

# Live-call audio format: fixed mono 16 kHz, 30 ms frames (480 samples, 960 bytes PCM). Fixed so the
# datagram size is predictable and both ends agree without negotiation.
CALL_RATE = 16000
FRAME_MS = 30
FRAME_SAMPLES = CALL_RATE * FRAME_MS // 1000     # 480
FRAME_BYTES = FRAME_SAMPLES * 2                  # int16 mono -> 960 bytes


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


# ---------------------------------------------------------------------------
# Live call: continuous capture + jitter-buffered playback
# ---------------------------------------------------------------------------
class MicStream:
    """Continuous microphone capture for a live call. Hands each ~FRAME_MS frame of mono int16 PCM at
    CALL_RATE to on_frame(pcm_bytes) as it is captured - no accumulation, unlike Recorder."""

    def __init__(self, on_frame, rate: int = CALL_RATE, frame_samples: int = FRAME_SAMPLES,
                 on_error=None):
        self.on_frame = on_frame
        self.on_error = on_error         # called once with the first frame error, so a dead call isn't silent
        self.rate = rate                 # the call's WIRE rate - every frame is emitted at this rate
        self.frame_samples = max(1, int(frame_samples))
        self._cap_rate = rate            # the actual capture rate (differs when the mic rejects CALL_RATE)
        self._stream = None
        self._reported = False

    @property
    def running(self) -> bool:
        return self._stream is not None

    def start(self) -> None:
        snd = _require_sd()
        # Capture at CALL_RATE when the mic supports it, otherwise at the device's own rate and resample
        # each block to CALL_RATE. Some mics reject 16 kHz, which used to make the WHOLE call fail to
        # start (sd.InputStream raised) even though message recording worked - because Recorder captures
        # at the device's native rate. Pick a rate the device accepts so a call never dies on this.
        self._cap_rate = self.rate
        try:
            snd.check_input_settings(samplerate=self.rate, channels=1, dtype="int16")
        except Exception:
            try:
                self._cap_rate = int(snd.query_devices(kind="input")["default_samplerate"])
            except Exception:
                self._cap_rate = 44100
        blocksize = max(1, round(self._cap_rate * self.frame_samples / self.rate))   # ~FRAME_MS per block
        self._stream = snd.InputStream(samplerate=self._cap_rate, channels=1, dtype="int16",
                                       blocksize=blocksize, callback=self._callback)
        self._stream.start()

    def _callback(self, indata, _frames, _time, _status):
        try:
            if self._cap_rate == self.rate:
                pcm = indata.tobytes()                   # (frame_samples, 1) int16 -> mono PCM bytes
            else:                                        # resample this block to exactly frame_samples
                x = np.asarray(indata, dtype=np.float64).reshape(-1)
                y = (np.interp(np.linspace(0, x.size - 1, self.frame_samples), np.arange(x.size), x)
                     if x.size else np.zeros(self.frame_samples))
                pcm = np.clip(np.round(y), -32768, 32767).astype(np.int16).tobytes()
            self.on_frame(pcm)                           # always exactly FRAME_BYTES at CALL_RATE
        except Exception as exc:                     # must not crash the audio thread ...
            if self.on_error and not self._reported:  # ... but report the first failure, don't hide it
                self._reported = True
                self.on_error(exc)

    def stop(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            stream.stop()
            stream.close()


class JitterPlayer:
    """Plays live-call frames with a small jitter buffer. push(seq, pcm) inserts a frame; the output
    callback pulls frames in sequence order, substituting silence for a missing or late one
    (play-or-drop) so loss degrades the call instead of stalling it. The ordering logic (_next_block)
    is pure and unit-testable with no audio device."""

    def __init__(self, rate: int = CALL_RATE, frame_bytes: int = FRAME_BYTES):
        self.rate = rate
        self.frame_bytes = frame_bytes
        self._buf: dict[int, bytes] = {}      # seq -> PCM frame bytes
        self._next = None                     # next seq to play (set on first push)
        self._lock = threading.Lock()
        self._stream = None
        self._silence = b"\x00" * frame_bytes
        self.played = 0
        self.lost = 0

    def push(self, seq: int, pcm: bytes) -> None:
        with self._lock:
            if self._next is None:
                self._next = seq              # start the cursor at the first frame we see
            if seq >= self._next:
                self._buf[seq] = pcm          # ignore frames already past (too late)
                if len(self._buf) > 1000:     # ~30 s: bound growth if playback ever stalls
                    for k in sorted(self._buf)[:len(self._buf) - 1000]:
                        self._buf.pop(k, None)

    def reset(self) -> None:
        """Re-anchor for a NEW stream (a fresh call restarts sequence numbers at 0). Without this the
        cursor stays at the old call's last seq, so every new-call frame looks 'too late' and is dropped
        - the audio is decoded but never played."""
        with self._lock:
            self._buf.clear()
            self._next = None

    def _next_block(self) -> bytes:
        """The next frame to play, advancing the cursor. Silence (counted as lost) for a gap. Pure -
        no audio device - so the loss/ordering behaviour is directly testable."""
        with self._lock:
            if self._next is None:
                return self._silence          # nothing received yet
            seq = self._next
            pcm = self._buf.pop(seq, None)
            for old in [k for k in self._buf if k < seq]:
                self._buf.pop(old, None)      # drop anything older than the cursor
            self._next = seq + 1
            if pcm is None:
                self.lost += 1
                return self._silence
            self.played += 1
            return pcm if len(pcm) == self.frame_bytes else self._silence

    def start(self) -> None:
        snd = _require_sd()
        self._stream = snd.OutputStream(samplerate=self.rate, channels=1, dtype="int16",
                                        blocksize=self.frame_bytes // 2, callback=self._callback)
        self._stream.start()

    def _callback(self, outdata, frames, _time, _status):
        buf = np.frombuffer(self._next_block(), dtype=np.int16)
        if buf.size < frames:
            buf = np.concatenate([buf, np.zeros(frames - buf.size, dtype=np.int16)])
        outdata[:] = buf[:frames].reshape(-1, 1)

    def stop(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            stream.stop()
            stream.close()
