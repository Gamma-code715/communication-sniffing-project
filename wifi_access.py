"""Wi-Fi access for the MITM: scan nearby networks and (optionally) connect - all with Windows'
built-in `netsh wlan`, no third-party driver or adapter.

Flow (the attacker is NOT pre-connected):
    scan()                       -> list the visible networks, pick the target hotspot
    wpa_crack.crack(...)         -> recover its passphrase offline (see wpa_crack.py)
    connect(ssid, passphrase)    -> join it (or the user types the passphrase into Windows by hand)

The parsing is split into pure functions (`parse_networks`, `parse_interfaces`) so it unit-tests
without live Wi-Fi; the `scan` / `connect` / `current_connection` wrappers just run `netsh` and
parse its output. Everything degrades to a safe empty result off Windows or when `netsh` is absent.
"""
from __future__ import annotations

import re
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from xml.sax.saxutils import escape

_NETSH = "netsh"
_CREATE_NO_WINDOW = 0x08000000           # don't flash a console window when called from the GUI


@dataclass
class Network:
    ssid: str
    auth: str = ""
    encryption: str = ""
    bssid: str = ""
    signal: str = ""
    channel: str = ""


def _run(args: list[str], timeout: float = 20.0) -> str:
    """Run a command and return stdout as text ('' on any failure / non-Windows)."""
    try:
        out = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                             creationflags=_CREATE_NO_WINDOW)
        return out.stdout or ""
    except Exception:
        return ""


def parse_networks(text: str) -> list[Network]:
    """Parse `netsh wlan show networks mode=bssid` output into Network rows (first BSSID per SSID)."""
    nets: list[Network] = []
    cur: Optional[Network] = None
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            cur = Network(ssid=m.group(1).strip())
            nets.append(cur)
            continue
        if cur is None:
            continue
        if line.startswith("Authentication"):
            cur.auth = line.split(":", 1)[1].strip()
        elif line.startswith("Encryption"):
            cur.encryption = line.split(":", 1)[1].strip()
        elif re.match(r"^BSSID\s+\d+\s*:", line) and not cur.bssid:
            cur.bssid = line.split(":", 1)[1].strip()
        elif line.startswith("Signal") and not cur.signal:
            cur.signal = line.split(":", 1)[1].strip()
        elif line.startswith("Channel") and not cur.channel:
            cur.channel = line.split(":", 1)[1].strip()
    return nets


def scan() -> list[Network]:
    """The networks Windows can currently see. Empty off Windows or if the Wi-Fi service is off."""
    return parse_networks(_run([_NETSH, "wlan", "show", "networks", "mode=bssid"]))


def parse_interfaces(text: str) -> dict[str, str]:
    """Parse `netsh wlan show interfaces` into a flat {field: value} map (State, SSID, Signal, ...)."""
    info: dict[str, str] = {}
    for raw in text.splitlines():
        if ":" in raw:
            k, v = raw.split(":", 1)
            k, v = k.strip(), v.strip()
            if k and k not in info:          # keep the first (interface-level) value for each key
                info[k] = v
    return info


def current_connection() -> dict[str, str]:
    """The current Wi-Fi association ({} if not connected): includes 'State' and 'SSID' when joined."""
    return parse_interfaces(_run([_NETSH, "wlan", "show", "interfaces"]))


def _profile_xml(ssid: str, passphrase: str) -> str:
    """A WPA2-Personal (AES) profile for `netsh wlan add profile`."""
    s, p = escape(ssid), escape(passphrase)
    return (
        '<?xml version="1.0"?>\n'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
        f"  <name>{s}</name>\n"
        f"  <SSIDConfig><SSID><name>{s}</name></SSID></SSIDConfig>\n"
        "  <connectionType>ESS</connectionType>\n"
        "  <connectionMode>manual</connectionMode>\n"
        "  <MSM><security>\n"
        "    <authEncryption><authentication>WPA2PSK</authentication>"
        "<encryption>AES</encryption><useOneX>false</useOneX></authEncryption>\n"
        "    <sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
        f"<keyMaterial>{p}</keyMaterial></sharedKey>\n"
        "  </security></MSM>\n"
        "</WLANProfile>\n"
    )


def connect(ssid: str, passphrase: str, log=None, timeout: float = 20.0) -> bool:
    """Join `ssid` with `passphrase` via a temporary WPA2PSK profile. Returns True once the Wi-Fi
    interface reports it is connected to that SSID. The user may instead type the passphrase into
    Windows by hand - this is the optional automated path. `log(msg, level)` surfaces what netsh
    reported and why a join failed, instead of swallowing it."""
    log = log or (lambda m, level="info": None)
    xml = _profile_xml(ssid, passphrase)
    tmp = Path(tempfile.gettempdir()) / f"cs401_{abs(hash(ssid)) % 10**8}.xml"
    try:
        tmp.write_text(xml, encoding="utf-8")
        for step, args in (("add profile", ["wlan", "add", "profile", f"filename={tmp}", "user=current"]),
                           ("connect", ["wlan", "connect", f"name={ssid}", f"ssid={ssid}"])):
            out = _run([_NETSH, *args]).strip()
            if out:
                log(f"netsh {step}: {out.splitlines()[-1]}", "info")   # netsh prints its result/error here
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        info = current_connection()
        if info.get("State", "").lower() == "connected" and info.get("SSID", "") == ssid:
            return True
        time.sleep(1.0)
    log(f"Did not connect to '{ssid}' within {timeout:.0f}s - check the password, that the network "
        "is in range, and that it is WPA2-Personal.", "warn")
    return False
