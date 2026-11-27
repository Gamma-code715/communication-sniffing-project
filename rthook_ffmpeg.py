# PyInstaller runtime hook: make the bundled FFmpeg shared libraries
# discoverable by torchcodec (XTTS's audio backend) before any app code runs.
import os
import sys

_base = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
for _d in (os.path.join(_base, "ffmpeg"), _base):
    if os.path.isdir(_d):
        os.environ["PATH"] = _d + os.pathsep + os.environ.get("PATH", "")
        try:
            os.add_dll_directory(_d)
        except (AttributeError, OSError):
            pass
