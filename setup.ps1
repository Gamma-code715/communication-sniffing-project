# CS401 Secure Voice - per-device setup (Windows, Python 3.10+).
#
# IMPORTANT: a virtual environment is NOT portable. Do NOT copy the .venv folder to another
# laptop - it hard-codes this machine's Python path and holds native wheels. Instead copy the
# project files (the .py files, requirements.txt, this script) to each device and run:
#
#     powershell -ExecutionPolicy Bypass -File setup.ps1
#
# Then start an app from the venv, e.g.:
#     .\.venv\Scripts\python.exe sender.py --name Alice

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

Write-Host "Creating .venv ..."
python -m venv .venv

Write-Host "Installing the base requirements (sender / receiver / MITM broadcast mode) ..."
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt

Write-Host ""
Write-Host "Base install done. Verify with:"
Write-Host "    .\.venv\Scripts\python.exe -m unittest test_crypto test_integration test_factoring test_wifi test_live"
Write-Host ""
Write-Host "Optional MITM extras (only on the attacker laptop; see README.md):"
Write-Host "  * ARP-spoof interception:  pip install scapy   (plus the npcap driver)"
Write-Host "  * Noise-robust speech-to-text:  pip install faster-whisper noisereduce"
Write-Host "  * Real voice cloning (XTTS) + live re-voice (FreeVC):  pip install coqui-tts[codec] torchaudio"
Write-Host "  * GPU (NVIDIA) acceleration - install the CUDA build of torch, e.g.:"
Write-Host "        pip install torch torchaudio --index-url https://download.pytorch.org/whl/cu124"
Write-Host "    FreeVC/XTTS then use the GPU automatically (~140x faster re-voice on a T1200); CS401_DEVICE=cpu forces CPU."
