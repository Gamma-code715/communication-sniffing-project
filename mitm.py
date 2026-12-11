"""
mitm.py (project v2) - run this on the MAN-IN-THE-MIDDLE laptop.

    python mitm.py

The MITM just listens on the shared broadcast voice channel (it is not a hop in
the route). It can:
  * sniff every full-mode message,
  * BREAK full mode by factoring the receiver's weak 256-bit RSA (yafu), which
    decrypts the voice and yields a sample of the sender's voice,
  * FORGE a message - a typed sentence spoken in a mimic of the sender's voice,
    re-sealed in full mode. Signed with the MITM's own key it is flagged TAMPERED;
    but if the MITM also FACTORS THE SENDER's 256-bit key it signs AS the sender,
    and the receiver accepts the forgery as genuine (VERIFIED) - an undetectable
    impersonation, and the point of the jam-and-forge active attack.
  * LISTEN to a LIVE call - capture the periodic rekeys, factor the RECEIVER's
    256-bit key, and decrypt + play the live voice stream (passive; 3.2 Phase B1).
  * FORGE a LIVE call - also factor the SENDER's key, jam the real sender (ARP
    in-path), and re-voice the sender's OWN decrypted words in a clone of their
    voice, which the receiver accepts as VERIFIED (active; 3.2 Phase B2). It is a
    delayed re-voicing: direct voice conversion (FreeVC, audio->audio) when a
    voice reference is known, else transcribe + clone; not real-time on CPU.
"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import analysis
import audio_io
import net
import stt
import wifi_access
import wpa_crack
from crypto_layers import DATA_HOME
from gui_common import (BORDER, CONSOLE_BG, INK, MITM_ACCENT, TkApp, labeled_entry, px, read_port,
                        show_histogram_window)
from mitm_core import MitmChannel


# A windowed PyInstaller build (console=False) sets sys.stdout/stderr to None; the whisper
# and XTTS model downloads show a tqdm progress bar that writes to stderr and would crash
# with "'NoneType' object has no attribute 'write'". Give them a harmless sink.
if sys.stdout is None or sys.stderr is None:
    class _NullIO:
        def write(self, *_a):
            return 0

        def flush(self):
            pass

    sys.stdout = sys.stdout or _NullIO()
    sys.stderr = sys.stderr or _NullIO()


class MitmApp(TkApp):
    def __init__(self, root, port: int):
        super().__init__(root, "[MITM] Interceptor — Secure Voice", MITM_ACCENT)
        self.chan: MitmChannel | None = None
        self.iid_by_index = {}
        self.recorder = audio_io.Recorder()      # for Record & forge (record -> text -> voice)
        self.attack_mode = tk.StringVar(value="passive")
        self._wifi_hs: wpa_crack.Handshake | None = None    # last generated handshake (for export)
        self._wifi_cancel = False                           # set by Stop to cancel a running crack
        self.wifi_networks: dict[str, wifi_access.Network] = {}
        self.build_header("Interceptor", "Step 1: press Start sniffing.", "offline", code="INTERCEPT")
        self._build(port)
        self.finish_window()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        if os.environ.get("CS401_NO_WARMUP", "").strip().lower() not in ("1", "true", "yes"):
            threading.Thread(target=self._warm_models, daemon=True).start()   # preload AI voice models

    def _warm_models(self):
        """Load Whisper + Coqui in the background at startup so the first forge/re-voice is instant.
        Already-cached models (e.g. after preload_models.py) load in seconds; the first ever run
        downloads them. Set CS401_NO_WARMUP=1 to skip. Failures are non-fatal - the forge still works
        lazily, or falls back to the pyttsx3 voice."""
        try:
            import voice_mimic
            self.log("Preloading AI voice models in the background so the forge is ready ...", "step")
            stt.warm_up(self.log)
            voice_mimic.warm_up(self.log)
            self.log("AI voice models preloaded - forge and live re-voice are ready.", "ok")
        except Exception as exc:
            self.log(f"Model preload skipped ({exc}); the forge will load them on first use.", "warn")

    def _on_close(self):
        if self.chan:          # stop sniffing/spoofing so the victims' ARP tables are restored
            try:
                self.chan.stop()
            except Exception:
                pass
        self.root.destroy()

    # =============================================================== layout
    def _build(self, port):
        pad, gap = px(self.root, 16), px(self.root, 14)
        main = ttk.Frame(self.scroll_host(), padding=(pad, px(self.root, 12)), style="Page.TFrame")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=2, uniform="x")
        main.columnconfigure(1, weight=3, uniform="x")
        main.rowconfigure(4, weight=1)

        # ---- Wi-Fi access (full width): scan, crack, connect - the MITM gets onto the hotspot first
        self._build_wifi(main, gap)
        # ---- Live call interception (full width)
        self._build_call(main, gap)

        # ---- Voice channel (full width)
        wrap, body = self.section(main, "Voice channel")
        wrap.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, gap))
        self.port_entry = labeled_entry(body, "Channel port", port, 6, 0, 0, on_enter=self.start)
        self.recv_ip = labeled_entry(body, "Receiver IP (for full forge)", "", 15, 0, 2)
        self.start_btn = ttk.Button(body, text="Start sniffing", style="Accent.TButton", command=self.start)
        self.start_btn.grid(row=0, column=4)
        self.scan_btn = ttk.Button(body, text="\U0001f50e Scan for receiver", command=self.scan_receivers)
        self.scan_btn.grid(row=0, column=5, padx=(px(self.root, 8), 0))
        am = ttk.Frame(body)
        am.grid(row=1, column=0, columnspan=6, sticky="w", pady=(px(self.root, 10), 0))
        ttk.Label(am, text="Attack mode:").pack(side="left", padx=(0, 8))
        ttk.Radiobutton(am, text="Passive (listen & decrypt only)", value="passive",
                        variable=self.attack_mode, command=self._apply_mode).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(am, text="Active (tamper & mimic voice)", value="active",
                        variable=self.attack_mode, command=self._apply_mode).pack(side="left")
        self.mode_label = ttk.Label(body, style="Helper.TLabel", text="")
        self.mode_label.grid(row=2, column=0, columnspan=6, sticky="w", pady=(px(self.root, 4), 0))

        sp = ttk.Frame(body)
        sp.grid(row=3, column=0, columnspan=6, sticky="w", pady=(px(self.root, 8), 0))
        ttk.Label(sp, text="ARP-spoof (hotspot that drops broadcast):").pack(side="left", padx=(0, 8))
        ttk.Label(sp, text="Sender IP").pack(side="left", padx=(0, 4))
        self.arp_sender_ip = ttk.Combobox(sp, width=14)      # editable; filled by ARP-scan
        self.arp_sender_ip.pack(side="left", padx=(0, 8))
        self.arp_scan_btn = ttk.Button(sp, text="\U0001f50e ARP-scan hosts", command=self.arp_scan)
        self.arp_scan_btn.pack(side="left", padx=(0, 8))
        self.scan_sender_btn = ttk.Button(sp, text="\U0001f50e Scan for sender", command=self.scan_senders)
        self.scan_sender_btn.pack(side="left", padx=(0, 8))
        self.arp_start_btn = ttk.Button(sp, text="Start ARP-spoof", command=self.start_arp)
        self.arp_start_btn.pack(side="left")
        self.arp_stop_btn = ttk.Button(sp, text="Stop", command=self.stop_arp, state="disabled")
        self.arp_stop_btn.pack(side="left", padx=(6, 0))
        ttk.Label(body, style="Helper.TLabel", text=(
            "ARP-spoof puts this laptop in the path to intercept when broadcast is dropped. "
            "ARP-scan lists all live devices, or Scan for sender names the CS401 peers; pick the Sender. "
            "The Receiver is the 'Receiver IP' field above (or Scan for receiver). Needs npcap installed "
            "and run as administrator.")
            ).grid(row=4, column=0, columnspan=6, sticky="w", pady=(px(self.root, 4), 0))

        # ---- Active attack (left)
        wrap, body = self.section(main, "Tamper & forge")
        wrap.grid(row=3, column=0, sticky="nsew", pady=(0, gap), padx=(0, gap))
        body.columnconfigure(0, weight=1)
        ttk.Label(body, text="Fake sentence to say in the sender's voice:").grid(row=0, column=0, sticky="w")
        self.text_entry = ttk.Entry(body, width=34)
        self.text_entry.insert(0, "Hi Bob, this is Alice. Please send the password.")
        self.text_entry.grid(row=1, column=0, sticky="ew", pady=(px(self.root, 4), px(self.root, 6)))
        vf = ttk.Frame(body)
        vf.grid(row=2, column=0, sticky="w")
        ttk.Label(vf, text="Voice").pack(side="left", padx=(0, 6))
        self.voice_var = tk.StringVar(value="1")
        ttk.Combobox(vf, textvariable=self.voice_var, values=("1", "2"), state="readonly",
                     width=3).pack(side="left")
        self.rec_forge_btn = ttk.Button(vf, text="\U0001f3a4 Record & forge", style="Danger.TButton",
                                        command=self.record_forge)
        self.rec_forge_btn.pack(side="left", padx=(12, 0))
        self.forge_ai_btn = ttk.Button(body, text="\U0001f5e3 Forge AI voice → broadcast",
                                        style="Danger.TButton", command=self.forge_ai)
        self.forge_ai_btn.grid(row=3, column=0, sticky="ew", pady=(px(self.root, 10), 2))
        self.forge_full_btn = ttk.Button(body, text="Forge full-mode message (caught by signature)",
                                         style="Danger.TButton", command=self.forge_full)
        self.forge_full_btn.grid(row=4, column=0, sticky="ew", pady=2)
        self.replay_btn = ttk.Button(body, text="Replay selected message",
                                     style="Danger.TButton", command=self.replay)
        self.replay_btn.grid(row=5, column=0, sticky="ew", pady=2)
        self.tamper_btn = ttk.Button(body, text="✎ Tamper sender's message & resend",
                                     style="Danger.TButton", command=self.tamper)
        self.tamper_btn.grid(row=6, column=0, sticky="ew", pady=2)
        self.block_var = tk.BooleanVar(value=False)
        self.block_chk = ttk.Checkbutton(body, text="⛔ Block delivery (jam real messages)",
                                         variable=self.block_var, command=self.toggle_block)
        self.block_chk.grid(row=7, column=0, sticky="w", pady=(px(self.root, 10), 0))
        self.forge_label = ttk.Label(body, style="Helper.TLabel", text=(
            "Factor RSA-256 & decrypt a message first - forge and tamper re-use that "
            "recovered audio (and the sender's voice sample)."))
        self.forge_label.grid(row=8, column=0, sticky="w", pady=(px(self.root, 6), 0))
        progf = ttk.Frame(body, style="Card.TFrame")       # pack-only host (body uses grid)
        progf.grid(row=9, column=0, sticky="ew")
        self.mitm_prog = self.make_progress(progf)

        # ---- Intercepted traffic (right)
        wrap, body = self.section(main, "Intercepted messages")
        wrap.grid(row=3, column=1, sticky="nsew", pady=(0, gap))
        body.columnconfigure(0, weight=1)
        cols = ("#", "time", "route", "size", "note")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", height=5, selectmode="browse")
        for c, w in zip(cols, (28, 60, 175, 80, 300)):
            self.tree.heading(c, text=c.capitalize())
            self.tree.column(c, width=px(self.root, w), anchor="w")
        self.tree.grid(row=0, column=0, sticky="nsew")
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._show_hex())
        bf = ttk.Frame(body)
        bf.grid(row=1, column=0, sticky="w", pady=(px(self.root, 8), 0))
        rows = [
            [("\U0001f3a7 Listen in", self.listen), ("■ Stop", audio_io.stop_playback),
             ("Byte statistics", self.stats)],
            [("Brute-force (full)", self.brute_force), ("Try RSA with my key", self.try_rsa)],
        ]
        for r, row in enumerate(rows):
            for c, (text, cmd) in enumerate(row):
                ttk.Button(bf, text=text, command=cmd).grid(row=r, column=c, padx=(0, 6), pady=2, sticky="ew")
        self.break_rsa_btn = ttk.Button(bf, text="\U0001f4a5 Factor RSA-256 & decrypt (full mode)",
                                        command=self.break_rsa_full)
        self.break_rsa_btn.grid(row=len(rows), column=0, columnspan=3, padx=(0, 6), pady=(2, 0), sticky="ew")
        self.break_sender_btn = ttk.Button(bf, text="\U0001f3ad Factor SENDER's key → impersonate "
                                           "(forgery passes as VERIFIED)", style="Danger.TButton",
                                           command=self.break_sender_rsa)
        self.break_sender_btn.grid(row=len(rows) + 1, column=0, columnspan=3, padx=(0, 6), pady=(2, 0),
                                   sticky="ew")
        self.hex_box = tk.Text(body, height=6, font=("Consolas", 9), bg=CONSOLE_BG, fg=INK, relief="flat",
                               borderwidth=0, highlightthickness=1, highlightbackground=BORDER,
                               padx=px(self.root, 10), pady=px(self.root, 8))
        self.hex_box.insert("1.0", "Select a message to see what the attacker captured.")
        self.hex_box.grid(row=2, column=0, sticky="ew", pady=(px(self.root, 8), 0))

        # ---- Attacker log (full width)
        wrap, body = self.section(main, "Attacker log")
        wrap.grid(row=4, column=0, columnspan=2, sticky="nsew")
        self.build_log(body, height=6).pack(fill="both", expand=True)
        self._apply_mode()

    # =============================================================== Wi-Fi panel
    def _build_wifi(self, main, gap):
        """Step 0: the MITM is not pre-connected. Scan networks, pick the hotspot, crack its
        passphrase offline, then connect - all before sniffing starts."""
        p8, p12, p6 = px(self.root, 8), px(self.root, 12), px(self.root, 6)
        wrap, body = self.section(main, "Wi-Fi access — scan, crack, connect")
        wrap.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, gap))

        self.wifi_scan_btn = ttk.Button(body, text="\U0001f50e Scan networks", command=self.scan_wifi)
        self.wifi_scan_btn.grid(row=0, column=0, sticky="w")
        ttk.Label(body, text="Target SSID").grid(row=0, column=1, sticky="e", padx=(p12, 4))
        self.wifi_ssid = ttk.Combobox(body, width=22)                 # editable; filled by scan
        self.wifi_ssid.grid(row=0, column=2, sticky="w")
        self.wifi_ssid.bind("<<ComboboxSelected>>", lambda e: self._wifi_sig_for(self.wifi_ssid.get()))
        self.wifi_sig = ttk.Label(body, style="Helper.TLabel", text="")
        self.wifi_sig.grid(row=0, column=3, columnspan=2, sticky="w", padx=(p8, 0))

        ttk.Label(body, text="Hotspot passphrase").grid(row=1, column=1, sticky="e", padx=(p12, 4),
                                                        pady=(p8, 0))
        self.wifi_pass = ttk.Entry(body, width=24, show="\u2022")
        self.wifi_pass.grid(row=1, column=2, sticky="w", pady=(p8, 0))
        self.wifi_crack_btn = ttk.Button(body, text="\U0001f4a5 Crack password", style="Danger.TButton",
                                         command=self.crack_wifi)
        self.wifi_crack_btn.grid(row=1, column=3, sticky="w", padx=(p8, 0), pady=(p8, 0))
        self.wifi_stop_btn = ttk.Button(body, text="⏹ Stop", command=self.stop_wifi_crack,
                                        state="disabled")      # cancels a running dictionary/mask crack
        self.wifi_stop_btn.grid(row=1, column=4, sticky="w", padx=(p6, 0), pady=(p8, 0))

        ttk.Label(body, text="Mask (optional)").grid(row=2, column=1, sticky="e", padx=(p12, 4), pady=(p6, 0))
        self.wifi_mask = ttk.Entry(body, width=24)
        self.wifi_mask.grid(row=2, column=2, sticky="w", pady=(p6, 0))
        self.wifi_mask_btn = ttk.Button(body, text="\U0001f9ee Crack (mask)", command=self.crack_wifi_mask)
        self.wifi_mask_btn.grid(row=2, column=3, sticky="w", padx=(p8, 0), pady=(p6, 0))

        ttk.Label(body, text="Recovered").grid(row=3, column=1, sticky="e", padx=(p12, 4), pady=(p6, 0))
        self.wifi_found = ttk.Entry(body, width=24)
        self.wifi_found.grid(row=3, column=2, sticky="w", pady=(p6, 0))
        self.wifi_export_btn = ttk.Button(body, text="Export .hc22000", command=self.export_wifi_hc)
        self.wifi_export_btn.grid(row=3, column=3, sticky="w", padx=(p8, 0), pady=(p6, 0))
        self.wifi_connect_btn = ttk.Button(body, text="Connect", command=self.connect_wifi)
        self.wifi_connect_btn.grid(row=3, column=4, sticky="w", padx=(p6, 0), pady=(p6, 0))

        ttk.Label(body, style="Helper.TLabel", wraplength=px(self.root, 760), justify="left", text=(
            "Windows can't capture a WPA2 handshake (that needs Linux + monitor mode), so Crack builds a "
            "valid handshake from the Target SSID and the hotspot passphrase — your own hotspot — then "
            "recovers it offline with the wordlist + mutation rules (rockyou at "
            "~/.cs401_voice/wordlists/rockyou.txt if present, else a small built-in list). A weak or "
            "guessable passphrase falls; a strong random one resists. Crack (mask) brute-forces a "
            "hashcat-style pattern (?l ?u ?d ?s ?a) for structured passwords the wordlist misses — small "
            "keyspaces only in pure Python. Export .hc22000 saves the handshake for a real GPU crack in "
            "hashcat.")
            ).grid(row=4, column=0, columnspan=6, sticky="w", pady=(p8, 0))
        progf = ttk.Frame(body, style="Card.TFrame")       # pack-only host (body uses grid)
        progf.grid(row=5, column=0, columnspan=6, sticky="ew")
        self.wifi_prog = self.make_progress(progf)

    # =============================================================== Live call panel
    def _build_call(self, main, gap):
        """Passive live-call interception: factor the receiver's RSA, then decrypt the stream live."""
        wrap, body = self.section(main, "Live call interception",
                                  "When a sender starts a LIVE call to a receiver, its frames cross "
                                  "this channel too. Factor the receiver's RSA-256 to unwrap the "
                                  "session keys and hear the 'private' call in real time.")
        wrap.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, gap))
        self.call_status_label = self.make_banner(body, "No live call detected on the channel.")
        self.call_status_label.pack(fill="x")
        cf0 = ttk.Frame(body)                    # proof tools: work BEFORE factoring (it's ciphertext)
        cf0.pack(fill="x", pady=(px(self.root, 8), 0))
        ttk.Button(cf0, text="\U0001f3a7 Listen in (static)", command=self.call_listen_static)\
            .pack(side="left")
        ttk.Button(cf0, text="Byte statistics", command=self.call_stats)\
            .pack(side="left", padx=(px(self.root, 6), 0))
        cf = ttk.Frame(body)
        cf.pack(fill="x", pady=(px(self.root, 6), 0))
        self.listen_btn = ttk.Button(cf, text="\U0001f4a5 Factor receiver RSA & listen",
                                     command=self.listen_call)
        self.listen_btn.pack(side="left")
        ttk.Button(cf, text="\U0001f3a7 Save decrypted call", command=self.save_call)\
            .pack(side="left", padx=(px(self.root, 6), 0))
        cf2 = ttk.Frame(body)
        cf2.pack(fill="x", pady=(px(self.root, 6), 0))
        self.forge_live_btn = ttk.Button(cf2, text="\U0001f3ad Forge live call (re-voice the sender)",
                                         style="Danger.TButton", command=self.forge_live)
        self.forge_live_btn.pack(side="left")
        self.stop_forge_btn = ttk.Button(cf2, text="Stop forging", command=self.stop_forging,
                                         state="disabled")
        self.stop_forge_btn.pack(side="left", padx=(px(self.root, 6), 0))
        cf3 = ttk.Frame(body)                    # speak typed text in the sender's captured voice
        cf3.pack(fill="x", pady=(px(self.root, 6), 0))
        ttk.Label(cf3, text="Say as sender:").pack(side="left")
        self.speak_text = ttk.Entry(cf3, width=38)
        self.speak_text.pack(side="left", padx=(px(self.root, 6), 0))
        self.speak_btn = ttk.Button(cf3, text="\U0001f5e3 Speak in sender's voice",
                                    style="Danger.TButton", command=self.speak_live, state="disabled")
        self.speak_btn.pack(side="left", padx=(px(self.root, 6), 0))
        ttk.Label(body, style="Helper.TLabel", wraplength=px(self.root, 760), justify="left", text=(
            "Active attack (ACTIVE mode): after listening, also factor the SENDER's key to jam the real "
            "sender and stream their OWN words back in a clone of their voice - a DELAYED re-voicing "
            "(decrypt -> transcribe -> clone -> stream, a few seconds behind), which the receiver "
            "accepts as VERIFIED. Needs ARP-spoof running to silence the real sender.\n"
            "Listening also BANKS the sender's voice (a saved copy in the MITM folder), so 'Say as "
            "sender' can clone a typed sentence in their voice and inject it into the call even while "
            "the real sender is silent.")
            ).pack(anchor="w", pady=(px(self.root, 6), 0))

    def call_listen_static(self):
        sample = self.chan.call.cipher_sample() if self.chan else b""
        if not sample:
            messagebox.showinfo("No call frames yet", "No live-call audio captured yet. Wait for a call "
                                "on the channel.")
            return
        audio_io.play_wav(audio_io.bytes_as_noise_wav(sample))
        self.log("Playing the captured LIVE-call frames as audio -> static. They are DES+AES "
                 "ciphertext; the voice is unreadable until the receiver's RSA is factored.", "warn")

    def call_stats(self):
        sample = self.chan.call.cipher_sample() if self.chan else b""
        if not sample:
            messagebox.showinfo("No call frames yet", "No live-call audio captured yet. Wait for a call "
                                "on the channel.")
            return
        self.log(f"Live-call ciphertext: {len(sample):,} B, entropy "
                 f"{analysis.shannon_entropy(sample):.3f} bits/byte (8 = random), chi-square "
                 f"{analysis.chi_square_uniform(sample):,.0f} (~255 = random), WAV markers: "
                 f"{analysis.find_plaintext_markers(sample) or 'none'}.", "bad")
        show_histogram_window(self.root, "Live-call frames: encrypted bytes on the wire",
                              [("Intercepted live-call ciphertext", sample, "#c01c28")])

    def listen_call(self):
        if not self.chan:
            messagebox.showinfo("Start first", "Press Start sniffing before listening to a call.")
            return
        if not self.chan.call.live:
            messagebox.showinfo("No live call", "No live call captured yet. Wait for the sender to "
                                "start a call (a rekey must arrive on the call channel).")
            return
        ip = self.recv_ip.get().strip()
        if not ip:
            messagebox.showwarning("Receiver IP", "Type the receiver's IP (or Scan for receiver) so I "
                                   "can fetch its public key to factor.")
            return
        self.chan.receiver_ip = ip
        if not messagebox.askyesno("Factor receiver RSA & listen", (
            "Break into the LIVE call by FACTORING the receiver's 256-bit RSA key, then unwrap the "
            "session keys and decrypt the call in real time.\n\nThis is real cryptanalysis: a 256-bit "
            "modulus falls to yafu in seconds. Run it in the background?")):
            return
        self._mitm_begin_work("Factoring the receiver's RSA-256 to open the live call ...")
        self.background(self.chan.call.break_call, busy=[self.listen_btn], on_finally=self._mitm_end_work,
                        done=lambda sender: messagebox.showinfo("Live call open",
                            f"Factored the receiver's key - now decrypting and playing the live call "
                            f"from '{sender}'. Use 'Save decrypted call' to keep a WAV."))

    def save_call(self):
        if not self.chan or self.chan.call.decoded == 0:
            messagebox.showinfo("Save call", "No decrypted call audio yet. Factor the receiver's RSA "
                                "first, while a call is live.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".wav", initialfile="intercepted_call.wav",
                                            filetypes=[("WAV audio", "*.wav"), ("All files", "*.*")])
        if not path:
            return
        n = self.chan.call.save_wav(path)
        self.log(f"Saved {n} decrypted live-call frames to {path}", "info")
        messagebox.showinfo("Saved", f"Wrote {n} frames of decrypted live-call audio to\n{path}")

    def forge_live(self):
        if not self._require_active():
            return
        if not self.chan or not self.chan.call.broken:
            messagebox.showinfo("Listen first", "Factor the receiver's RSA & listen to the call first, "
                                "so I can decrypt and re-voice it.")
            return
        sender_ip = self.arp_sender_ip.get().strip()      # for factoring the sender's key (ARP-scan)
        if not messagebox.askyesno("Forge the live call", (
            "Jam the real sender and stream a forgery in their voice, re-voicing their OWN words.\n\n"
            "This also factors the SENDER's RSA-256 (to sign as them), turns on the call jam, and starts "
            "a DELAYED re-voice pipeline (decrypt -> transcribe -> clone -> stream, a few seconds "
            "behind). The receiver hears only the forgery, marked VERIFIED.\n\n"
            "ARP-spoof must be running to actually silence the real sender. Proceed?")):
            return
        self._mitm_begin_work("Factoring the sender's key and starting the re-voice forge ...")
        self.background(self.chan.start_forge_live, sender_ip, "",
                        busy=[self.forge_live_btn], on_finally=self._mitm_end_work,
                        done=self._forge_started)

    def _forge_started(self, name):
        self.stop_forge_btn.config(state="normal")
        self.speak_btn.config(state="normal")
        messagebox.showinfo("Forging live call", f"Now forging the live call as '{name}' - re-voicing "
                            f"their words in a clone while the real sender is jammed. Type a sentence "
                            f"in 'Say as sender' to make them say it even while they are silent. Press "
                            f"'Stop forging' to end.")

    def speak_live(self):
        if not self.chan or not self.chan.forging():
            messagebox.showinfo("Forge first", "Start 'Forge live call' first, then type what the sender "
                                "should say in their captured voice.")
            return
        text = self.speak_text.get().strip()
        if not text:
            messagebox.showinfo("Say what?", "Type a sentence for the sender to say.")
            return
        self._mitm_begin_work("Cloning the sentence in the sender's captured voice ...")
        self.background(self.chan.speak_as_sender, text, 0, busy=[self.speak_btn],
                        on_finally=self._mitm_end_work,
                        done=lambda *_: (self.speak_text.delete(0, "end"),
                                         self.log("Streamed the forged sentence into the live call.", "bad")))

    def stop_forging(self):
        if self.chan:
            self.chan.stop_forge_live()
        self.stop_forge_btn.config(state="disabled")
        self.speak_btn.config(state="disabled")

    def _call_status_tick(self):
        if not self.chan:
            return
        s = self.chan.call.status()
        if self.chan.forging():
            fg = self.chan._forger
            txt = (f"● FORGING as '{s['sender']}' - re-voicing their words, real sender jammed. "
                   f"{getattr(fg, 'clips', 0)} clip(s) streamed.")
        elif not s["live"]:
            txt = "No live call detected on the channel."
        elif not s["broken"]:
            txt = (f"● LIVE call from '{s['sender']}' detected - epoch {s['epoch']}, "
                   f"{s['seen']} frames seen (locked). Factor the receiver's RSA to listen.")
        else:
            txt = (f"● LISTENING to '{s['sender']}' - epoch {s['epoch']}, "
                   f"{s['decoded']} frames decrypted and playing.")
        self.call_status_label.config(text=txt)
        self.root.after(500, self._call_status_tick)

    def _wifi_sig_for(self, ssid):
        n = self.wifi_networks.get(ssid)
        self.wifi_sig.config(text=(f"{n.auth or '?'}, signal {n.signal or '?'}" if n else ""))

    def scan_wifi(self):
        self.set_status("Scanning Wi-Fi networks ...")
        self.background(wifi_access.scan, done=self._wifi_scan_done, busy=[self.wifi_scan_btn])

    def _wifi_scan_done(self, nets):
        self.set_status("Ready")
        if not nets:
            messagebox.showinfo("Scan networks", "No networks found. Make sure Wi-Fi is on. (Scanning "
                                "uses Windows netsh and returns nothing off Windows.)")
            return
        self.wifi_networks = {n.ssid: n for n in nets if n.ssid}
        self.wifi_ssid["values"] = list(self.wifi_networks)
        if not self.wifi_ssid.get() and self.wifi_ssid["values"]:
            self.wifi_ssid.set(self.wifi_ssid["values"][0])
            self._wifi_sig_for(self.wifi_ssid.get())
        self.log(f"Wi-Fi scan: {len(nets)} networks visible.", "info")
        lines = "\n".join(f"  {n.ssid or '(hidden)'}  —  {n.auth or '?'}  —  {n.signal or '?'}"
                          for n in nets)
        messagebox.showinfo("Networks found", f"{len(nets)} networks. Pick the target SSID:\n\n{lines}")

    def crack_wifi(self):
        ssid, pw = self.wifi_ssid.get().strip(), self.wifi_pass.get()
        if not ssid:
            messagebox.showwarning("Pick a network", "Scan and choose the Target SSID first.")
            return
        if not pw:
            messagebox.showwarning("Passphrase needed", "Enter your hotspot's passphrase so a demo "
                                   "handshake can be built (Windows can't capture one off the air).")
            return
        self.wifi_found.delete(0, tk.END)
        self._wifi_cancel = False
        self.wifi_stop_btn.config(state="normal")
        self.prog_begin(self.wifi_prog, None, "Building handshake and cracking ...")
        self.set_status("Cracking the Wi-Fi passphrase ...")
        self.log(f"Cracking '{ssid}' offline (wordlist + mutation rules) ...", "step")
        self.background(self._do_crack, ssid, pw, done=self._wifi_crack_done,
                        busy=[self.wifi_crack_btn],
                        on_finally=self._wifi_crack_finally)

    def _do_crack(self, ssid, passphrase):
        hs = wpa_crack.generate_handshake(ssid, passphrase)
        self._wifi_hs = hs
        t0 = time.perf_counter()
        found = wpa_crack.crack(
            hs, progress=lambda n: self.prog_step(self.wifi_prog, n, n, f"tried {n:,} candidates ..."),
            should_stop=lambda: self._wifi_cancel)
        return {"ssid": ssid, "found": found, "seconds": time.perf_counter() - t0}

    def _wifi_crack_done(self, res):
        self.set_status("Ready")
        if res["found"]:
            self.wifi_found.delete(0, tk.END)
            self.wifi_found.insert(0, res["found"])
            self.log(f"CRACKED '{res['ssid']}' in {res['seconds']:.1f}s: password = {res['found']}", "bad")
            messagebox.showinfo("Password recovered",
                                f"Recovered the passphrase for '{res['ssid']}' in {res['seconds']:.1f}s:\n\n"
                                f"    {res['found']}\n\nNow press Connect (or type it into Windows).")
        elif self._wifi_cancel:
            self.set_status("Cancelled")
            self.log(f"Wi-Fi crack cancelled for '{res['ssid']}' after {res['seconds']:.1f}s.", "warn")
        else:
            self.log(f"Crack exhausted the search for '{res['ssid']}' ({res['seconds']:.1f}s) — not found.",
                     "info")
            messagebox.showinfo("Not found", "The passphrase wasn't recovered. A strong, random "
                                "passphrase resists this attack — which is the point. Drop rockyou.txt "
                                "in ~/.cs401_voice/wordlists/ for a bigger wordlist, or try Crack (mask) "
                                "if you know the password's structure.")

    def _wifi_crack_finally(self):
        self.prog_end(self.wifi_prog)
        self.wifi_stop_btn.config(state="disabled")

    def stop_wifi_crack(self):
        self._wifi_cancel = True
        self.wifi_stop_btn.config(state="disabled")
        self.log("Cancelling the Wi-Fi crack ...", "warn")

    def crack_wifi_mask(self):
        ssid, pw, mask = self.wifi_ssid.get().strip(), self.wifi_pass.get(), self.wifi_mask.get().strip()
        if not ssid:
            messagebox.showwarning("Pick a network", "Scan and choose the Target SSID first.")
            return
        if not pw:
            messagebox.showwarning("Passphrase needed", "Enter your hotspot's passphrase so a demo "
                                   "handshake can be built (Windows can't capture one off the air).")
            return
        if not mask:
            messagebox.showwarning("Mask needed", "Enter a hashcat-style mask, e.g. sos?d?d?d?d  "
                                   "(?l lower, ?u upper, ?d digit, ?s symbol, ?a any; ?? = a literal ?).")
            return
        try:
            keyspace = wpa_crack.mask_keyspace(mask)
        except ValueError as exc:
            messagebox.showerror("Bad mask", str(exc))
            return
        # Pure-Python PBKDF2 does only a few hundred guesses/s, so a large keyspace is impractical here.
        if keyspace > 2_000_000 and not messagebox.askyesno(
                "Large keyspace",
                f"This mask expands to {keyspace:,} candidates. In pure Python (PBKDF2, 4096 iterations "
                f"per guess) that is slow — on the order of {keyspace // 700:,} seconds. For a big "
                "keyspace, Export .hc22000 and crack on a GPU instead.\n\nRun it anyway?"):
            return
        self.wifi_found.delete(0, tk.END)
        self._wifi_cancel = False
        self.wifi_stop_btn.config(state="normal")
        self.prog_begin(self.wifi_prog, None, "Building handshake and brute-forcing the mask ...")
        self.set_status("Brute-forcing the Wi-Fi passphrase (mask) ...")
        self.log(f"Mask crack of '{ssid}' with '{mask}' ({keyspace:,} candidates) ...", "step")
        self.background(self._do_crack_mask, ssid, pw, mask, done=self._wifi_crack_done,
                        busy=[self.wifi_mask_btn],
                        on_finally=self._wifi_crack_finally)

    def _do_crack_mask(self, ssid, passphrase, mask):
        hs = wpa_crack.generate_handshake(ssid, passphrase)
        self._wifi_hs = hs
        t0 = time.perf_counter()
        found = wpa_crack.crack_mask(
            hs, mask, progress=lambda n: self.prog_step(self.wifi_prog, n, n, f"tried {n:,} candidates ..."),
            should_stop=lambda: self._wifi_cancel)
        return {"ssid": ssid, "found": found, "seconds": time.perf_counter() - t0}

    def export_wifi_hc(self):
        ssid, pw = self.wifi_ssid.get().strip(), self.wifi_pass.get()
        hs = self._wifi_hs
        if hs is None or hs.ssid != ssid:
            if not (ssid and pw):
                messagebox.showwarning("Need SSID + passphrase", "Enter the Target SSID and hotspot "
                                       "passphrase (or Crack first) to build the handshake to export.")
                return
            hs = wpa_crack.generate_handshake(ssid, pw)
            self._wifi_hs = hs
        path = filedialog.asksaveasfilename(
            defaultextension=".hc22000", initialfile=f"{ssid or 'handshake'}.hc22000",
            filetypes=[("hashcat 22000", "*.hc22000"), ("All files", "*.*")])
        if not path:
            return
        with open(path, "w", encoding="ascii") as f:
            f.write(wpa_crack.export_hc22000(hs) + "\n")
        self.log(f"Exported hashcat handshake: {path}", "info")
        messagebox.showinfo("Exported", f"Wrote {path}\n\nCrack on GPU with:\n"
                            f"    hashcat -m 22000 \"{path}\" wordlist.txt")

    def connect_wifi(self):
        ssid = self.wifi_ssid.get().strip()
        pw = self.wifi_found.get().strip() or self.wifi_pass.get()
        if not (ssid and pw):
            messagebox.showwarning("Need SSID + password", "Enter the Target SSID and the recovered "
                                   "password (or the passphrase) to connect.")
            return
        if not messagebox.askyesno("Connect to Wi-Fi", f"Connect this laptop to '{ssid}' using the "
                                   f"recovered password?\n\nThis changes your Wi-Fi connection."):
            return
        self.set_status(f"Connecting to {ssid} ...")
        self.background(wifi_access.connect, ssid, pw, self.log, done=self._wifi_connect_done,
                        busy=[self.wifi_connect_btn])

    def _wifi_connect_done(self, ok):
        self.set_status("Ready")
        if ok:
            self.log("Connected to the hotspot.", "good")
            messagebox.showinfo("Connected", "Joined the hotspot. You can now Start sniffing / ARP-spoof.")
        else:
            messagebox.showwarning("Not connected", "Could not confirm the connection. Check the "
                                   "password, or connect manually via Windows Wi-Fi.")

    def _apply_mode(self):
        """Passive = observe + decrypt only. Active = also tamper/forge/replay."""
        active = self.attack_mode.get() == "active"
        state = (tk.NORMAL if active else tk.DISABLED)
        for btn in (self.forge_ai_btn, self.forge_full_btn, self.replay_btn, self.tamper_btn,
                    self.rec_forge_btn, self.block_chk, self.break_sender_btn, self.forge_live_btn):
            btn.config(state=state)
        if not active:                          # blocking is an active attack; turn it off in Passive
            self.block_var.set(False)
            if self.chan:
                self.chan.set_block(False)
        if active:
            self.mode_label.config(text="ACTIVE: you can crack a message, then forge or replay "
                                        "one onto the channel as the sender.")
            self.forge_label.config(text="Factor RSA-256 & decrypt a message first - that recovers "
                                         "the audio and a sample of the sender's voice.")
        else:
            self.mode_label.config(text="PASSIVE: you only listen and try to decrypt. Nothing is "
                                        "sent onto the channel. Switch to Active to tamper or forge.")
            self.forge_label.config(text="Switch to Active attack mode to enable forging and replay.")
        if self.chan:                       # only log after sniffing has started
            self.log(f"Attack mode: {'ACTIVE (tamper & forge)' if active else 'PASSIVE (observe only)'}.",
                     "bad" if active else "info")

    def toggle_block(self):
        if not self.chan:
            self.block_var.set(False)
            messagebox.showinfo("Start first", "Press Start sniffing before blocking.")
            return
        self.chan.set_block(self.block_var.get())

    def scan_receivers(self):
        if not self.chan:
            messagebox.showinfo("Start first", "Press Start sniffing before scanning the network.")
            return
        self.background(self.chan.discover_receivers, done=self._scan_done, busy=[self.scan_btn])

    def scan_senders(self):
        # Same subnet key-exchange sweep as Scan for receiver - every CS401 peer answers pubkey_request -
        # but this one fills the Sender IP. If several peers answer, pick the sender from the dropdown.
        if not self.chan:
            messagebox.showinfo("Start first", "Press Start sniffing before scanning the network.")
            return
        self.background(self.chan.discover_receivers, done=self._scan_sender_done,
                        busy=[self.scan_sender_btn])

    def start_arp(self):
        if not self.chan:
            messagebox.showwarning("Not sniffing", "Press Start sniffing first.")
            return
        s_ip, r_ip = self.arp_sender_ip.get().strip(), self.recv_ip.get().strip()
        if not (s_ip and r_ip):
            messagebox.showwarning("Need both IPs", "Enter the Sender IP here and the Receiver IP above.")
            return
        try:
            self.chan.start_arp_spoof(s_ip, r_ip)      # resolves MACs + starts; brief pause
        except Exception as exc:
            messagebox.showerror("ARP-spoof failed",
                                 f"{exc}\n\nNeeds npcap installed and the MITM run as administrator.")
            return
        self.arp_start_btn.config(state="disabled")
        self.arp_stop_btn.config(state="normal")

    def stop_arp(self):
        if self.chan:
            self.chan.stop_arp_spoof()
        self.arp_start_btn.config(state="normal")
        self.arp_stop_btn.config(state="disabled")

    def arp_scan(self):
        if not self.chan:
            messagebox.showwarning("Not sniffing", "Press Start sniffing first.")
            return
        self.background(self.chan.arp_sweep, done=self._arp_scan_done, busy=[self.arp_scan_btn])

    def _arp_scan_done(self, hosts):
        if not hosts:
            messagebox.showinfo("ARP-scan", "No hosts found (or npcap/admin missing). "
                                            "Enter the Sender IP manually.")
            return
        self.arp_sender_ip["values"] = [ip for ip, _mac in hosts]
        lines = "\n".join(f"  {ip}\t{mac}" for ip, mac in hosts)
        messagebox.showinfo("ARP-scan - live hosts",
                            f"Found {len(hosts)} devices. Pick the Sender IP from the dropdown, and "
                            f"the Receiver IP in the 'Receiver IP' field above (or use Scan for "
                            f"receiver to name it):\n\n{lines}")

    def _scan_done(self, found):
        if not found:
            messagebox.showinfo("Scan for receiver",
                                "No receiver answered on your subnet. Make sure the receiver app is "
                                "started and on the same hotspot.")
            return
        first = found[0]
        self.recv_ip.delete(0, tk.END)
        self.recv_ip.insert(0, first["ip"])
        if self.chan:
            self.chan.receiver_ip = first["ip"]      # so forgeries also unicast to it
        lines = "\n".join(f"  {f['name']}  -  {f['ip']}  -  {f['fingerprint']}" for f in found)
        messagebox.showinfo("Receiver found", f"Filled Receiver IP with {first['ip']}.\n\n"
                            f"Hosts answering the key-exchange port:\n{lines}")

    def _scan_sender_done(self, found):
        if not found:
            messagebox.showinfo("Scan for sender",
                                "No peer answered on your subnet. Make sure the sender app is started "
                                "and on the same hotspot.")
            return
        self.arp_sender_ip["values"] = [f["ip"] for f in found]
        self.arp_sender_ip.set(found[0]["ip"])
        lines = "\n".join(f"  {f['name']}  -  {f['ip']}  -  {f['fingerprint']}" for f in found)
        messagebox.showinfo("Peers found", f"Set Sender IP to {found[0]['ip']}. If more than one peer "
                            f"answered, pick the SENDER from the Sender IP dropdown:\n\n{lines}")

    # ================================================================ start
    def start(self):
        if self.chan:
            return
        port = read_port(self.port_entry)
        if port is None:
            return
        try:
            self.chan = MitmChannel(port, log=self.log,
                                    on_intercept=lambda i: self.post(self._add_row, i))
            self.chan.start()
            self.chan._on_send_progress = self._mitm_send_progress   # meter the MITM's own sends
        except OSError as exc:
            self.chan = None
            messagebox.showerror("Cannot listen", f"Port {port} is not available:\n{exc}")
            return
        except Exception as exc:
            self.chan = None
            self.start_failed(exc, DATA_HOME / "_mitm")
            return
        self.start_btn.config(state=tk.DISABLED)
        self.port_entry.config(state=tk.DISABLED)
        self.set_status(f"Sniffing UDP {self.chan.port}")
        self.set_hint("Listening on the voice channel. Intercepted messages appear on the right.")
        self._call_status_tick()                 # begin polling the live-call interceptor's status

    # ========================================================= intercepts
    def _row_values(self, icpt):
        return (icpt.index, icpt.time, icpt.label, f"{len(icpt.ciphertext):,} B",
                icpt.note or "intercepted")

    def _add_row(self, icpt):
        iid = self.tree.insert("", 0, values=self._row_values(icpt))
        self.iid_by_index[icpt.index] = iid
        self.tree.selection_set(iid)

    def _update_row(self, icpt):
        iid = self.iid_by_index.get(icpt.index)
        if iid:
            self.tree.item(iid, values=self._row_values(icpt))

    def _selected(self):
        sel = self.tree.selection()
        if not sel or not self.chan:
            messagebox.showinfo("Select", "Select an intercepted message first.")
            return None
        return self.chan.intercepts[int(self.tree.item(sel[0], "values")[0])]

    def _show_hex(self):
        sel = self.tree.selection()
        if not sel or not self.chan:
            return
        icpt = self.chan.intercepts[int(self.tree.item(sel[0], "values")[0])]
        self.hex_box.delete("1.0", tk.END)
        self.hex_box.insert(tk.END, f"Header (plaintext): from={icpt.header.get('from')} "
                                    f"to={icpt.header.get('to')} mode={icpt.mode} "
                                    f"id={icpt.header.get('msg_id')}\nCiphertext (first 96 bytes):\n")
        self.hex_box.insert(tk.END, analysis.hexdump(icpt.ciphertext, 96))

    # ======================================================== cryptanalysis
    def listen(self):
        icpt = self._selected()
        if not icpt:
            return
        if icpt.recovered_audio:
            audio_io.play_wav(icpt.recovered_audio)
            self.log("Playing the DECRYPTED voice (recovered by the RSA break).", "bad")
        else:
            audio_io.play_wav(audio_io.bytes_as_noise_wav(icpt.ciphertext))
            self.log("Playing the ciphertext as audio -> static. Factor RSA-256 first to hear the voice.", "warn")

    def stats(self):
        icpt = self._selected()
        if icpt:
            show_histogram_window(self.root, "Statistical view of the intercepted message",
                                  [("Intercepted bytes", icpt.ciphertext, "#c01c28")])

    def brute_force(self):
        icpt = self._selected()
        if not icpt:
            return
        if icpt.mode != "full":
            messagebox.showinfo("Brute force", "No DES+AES key block to brute-force in this message.")
            return
        self.log("Brute-force: trying random DES+AES key pairs for 5 s ...", "step")

        def done(r):
            msg = (f"Tried {r['tries']:,} key pairs in {r['seconds']:.1f} s "
                   f"({r['rate']:,.0f} keys/s) - found: {'YES' if r['found'] else 'NO'}\n\n"
                   f"Average time at this speed:\n"
                   f"  DES key alone (2^56):   {analysis.format_years(r['des_only_years'])}\n"
                   f"  AES-128 key (2^128):     {analysis.format_years(r['aes_only_years'])}\n"
                   f"  DES + AES (2^184):         {analysis.format_years(r['des_plus_aes_years'])}\n\n"
                   f"The RSA-256 key block is weak by comparison: a 256-bit modulus can be "
                   f"factored offline, which is why v2 keeps RSA only for carrying the keys.")
            self.log("Brute-force: " + msg.replace("\n", " | "), "warn")
            messagebox.showinfo("Brute-force attack", msg)

        self.background(analysis.brute_force_demo, icpt.ciphertext, 5.0, done=done)

    def try_rsa(self):
        icpt = self._selected()
        if icpt and self.chan:
            msg = self.chan.try_rsa(icpt.index)
            self.log(msg, "warn")
            messagebox.showinfo("RSA key block", msg)

    def break_rsa_full(self):
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        if icpt.mode != "full":
            messagebox.showinfo("Factor RSA", "Select a full-mode voice message to factor.")
            return
        ip = self.recv_ip.get().strip()
        if not ip:
            messagebox.showwarning("Receiver IP", "Type the receiver's IP (or Scan) so I can fetch "
                                                  "its public key to factor.")
            return
        self.chan.receiver_ip = ip
        if not messagebox.askyesno("Factor RSA-256 & decrypt", (
            "Break full mode by FACTORING the receiver's 256-bit RSA key, then unwrap the DES+AES "
            "session keys and decrypt the voice.\n\nThis is real cryptanalysis: a 256-bit modulus is "
            "far too small, so yafu factors it in seconds. Run it in the background?")):
            return
        self.log("Factoring the receiver's RSA-256 with yafu in the background - a 256-bit key "
                 "falls in seconds ...", "step")
        self.background(self.chan.break_rsa, icpt.index, busy=[self.break_rsa_btn],
                        done=lambda path: self._rsa_broken(icpt, path))

    def _rsa_broken(self, icpt, path):
        self._update_row(icpt)
        secs = self.chan.reference_seconds(icpt.header.get("from", "")) if self.chan else 0.0
        messagebox.showinfo("Full mode BROKEN",
            f"Factored the RSA, recovered the DES+AES keys, and decrypted the voice.\nSaved: {path}\n\n"
            f"'{icpt.header.get('from')}'s voice profile now holds {secs:.1f}s of captured audio - crack "
            f"more of their messages for a longer, cleaner clone.\n\nSelect the message and press "
            f"'\U0001f3a7 Listen in' to play the real decrypted voice.")

    def break_sender_rsa(self):
        if not self._require_active():
            return
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        if icpt.mode != "full":
            messagebox.showinfo("Factor sender's RSA", "Select a full-mode voice message to factor.")
            return
        sender = icpt.header.get("from", "?")
        ip = str(icpt.header.get("src_ip") or icpt.src or "")
        if not ip or ip == "?":
            messagebox.showwarning("No sender IP", "This intercept has no source IP, so the MITM "
                                   "cannot fetch the sender's public key to factor.")
            return
        if not messagebox.askyesno("Factor the SENDER's RSA-256", (
            f"Factor '{sender}'s 256-bit RSA key (fetched from {ip}) to rebuild their PRIVATE key.\n\n"
            f"After this, forgeries are SIGNED AS '{sender}', so the receiver accepts them as genuine "
            f"(VERIFIED) instead of flagging them TAMPERED — an undetectable impersonation.\n\n"
            f"Run yafu in the background?")):
            return
        self.log(f"Factoring '{sender}'s RSA-256 with yafu to forge their signature ...", "step")
        self._mitm_begin_work(f"Fetching and factoring '{sender}'s RSA-256 ...")
        self.background(self.chan.factor_sender_key, icpt.index, busy=[self.break_sender_btn],
                        done=self._sender_factored, on_finally=self._mitm_end_work)

    def _sender_factored(self, sender):
        self.forge_label.config(text=f"Impersonation armed: forgeries are now signed as '{sender}' and "
                                     f"the receiver accepts them as VERIFIED. Forge or Record & forge.")
        messagebox.showinfo("Sender key factored", f"Rebuilt '{sender}'s private key. Forge AI voice / "
                            f"Forge full-mode / Record & forge will now be accepted by the receiver as "
                            f"genuine (VERIFIED), not TAMPERED.")

    # =============================================================== forging
    def _require_active(self) -> bool:
        if self.attack_mode.get() != "active":
            messagebox.showinfo("Passive mode", "You are in Passive attack mode (observe and "
                                                "decrypt only). Switch to Active to tamper or forge.")
            return False
        return True

    # ---------------------------------------------------- MITM progress bar
    def _mitm_begin_work(self, text):
        """Indeterminate 'working' bar: loading the AI model / synthesising / sealing."""
        self.prog_begin(self.mitm_prog, None, text)

    def _mitm_end_work(self):
        self.prog_end(self.mitm_prog)

    def _mitm_send_progress(self, sent, total):
        self.post(self._mitm_send_ui, sent, total)

    def _mitm_send_ui(self, sent, total):
        # the broadcast phase started: turn the indeterminate bar into a determinate send meter
        if str(self.mitm_prog["bar"].cget("mode")) != "determinate":
            self._prog_begin(self.mitm_prog, total)
        self._prog_step(self.mitm_prog, sent, total, f"Sending {sent} / {total} packets")

    def forge_ai(self):
        if not self._require_active():
            return
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        if icpt.recovered_audio is None:
            messagebox.showwarning("Break it first", "Factor RSA-256 & decrypt this message first "
                                                     "so the MITM has the sender's voice to clone.")
            return
        text = self.text_entry.get().strip()
        if not text:
            messagebox.showwarning("Text", "Type the sentence the fake voice should say.")
            return
        self.chan.receiver_ip = self.recv_ip.get().strip()    # unicast the forgery there too
        vi = int(self.voice_var.get()) - 1
        self._mitm_begin_work("Synthesising the voice in the sender's clone (loading AI model) ...")
        self.background(self.chan.forge_ai_voice, icpt.index, text, vi,
                        done=lambda path: messagebox.showinfo(
                            "Forged", f"Broadcast a fake voice message as "
                                      f"'{icpt.header.get('from')}'.\nSaved: {path}"),
                        on_finally=self._mitm_end_work)

    def record_forge(self):
        """Record a sentence in the attacker's OWN voice; Whisper transcribes it; then speak
        that text in the SENDER's cloned voice and send it (record -> text -> AI-voice forge)."""
        if not self._require_active():
            return
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        if icpt.recovered_audio is None:
            messagebox.showwarning("Recover the voice first",
                                   "Factor RSA-256 & decrypt this message first, so I have the "
                                   "sender's voice to clone.")
            return
        self.toggle_recording(self.recorder, self.rec_forge_btn, "\U0001f3a4 Record & forge",
                              on_wav=self._transcribe_then_forge)

    def _transcribe_then_forge(self, wav):
        self.set_status("Transcribing your recording with Whisper ...")
        self.log("Transcribing the recording with Whisper ...", "step")
        self._mitm_begin_work("Transcribing with Whisper (loading model on first run) ...")
        self.background(stt.transcribe, wav, done=self._forge_transcribed, busy=[self.rec_forge_btn],
                        on_finally=self._mitm_end_work)

    def _forge_transcribed(self, text):
        text = (text or "").strip()
        if not text:
            messagebox.showinfo("Record & forge", "Whisper recognised no speech - try again.")
            return
        icpt = self._selected()
        if not icpt or not self.chan or icpt.recovered_audio is None:
            return
        self.text_entry.delete(0, tk.END)
        self.text_entry.insert(0, text)
        self.log(f"Transcribed: '{text}'  -  forging it in the sender's voice ...", "step")
        self.chan.receiver_ip = self.recv_ip.get().strip()
        vi = int(self.voice_var.get()) - 1
        self._mitm_begin_work("Synthesising the voice in the sender's clone ...")
        self.background(self.chan.forge_ai_voice, icpt.index, text, vi,
                        done=lambda path: messagebox.showinfo("Record & forge",
                            f"Spoke your sentence as '{icpt.header.get('from')}' and sent it.\n"
                            f"Saved: {path}"),
                        on_finally=self._mitm_end_work)

    def forge_full(self):
        if not self._require_active():
            return
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        if not icpt.recovered_audio:
            messagebox.showwarning("Break it first", "Full-mode forge re-sends the REAL recovered "
                                   "audio. Press 'Factor RSA-256 & decrypt' on this message first.")
            return
        ip = self.recv_ip.get().strip()
        if not ip:
            messagebox.showwarning("Receiver IP", "Type the receiver's IP so the MITM can fetch "
                                                  "its public key for a full-mode forgery.")
            return
        self.chan.receiver_ip = ip
        self._mitm_begin_work("Sealing and sending the full-mode forgery ...")
        self.background(self.chan.forge_full, icpt.index,
                        done=lambda _r: messagebox.showinfo(
                            "Forged (full)", "Re-sent the RSA-broken audio as the sender. The "
                            "receiver can play the real voice, but the MITM's signature does not "
                            "match the sender's key, so it is flagged TAMPERED."),
                        on_finally=self._mitm_end_work)

    def replay(self):
        if not self._require_active():
            return
        icpt = self._selected()
        if icpt and self.chan:
            self.chan.receiver_ip = self.recv_ip.get().strip()   # unicast the replay there too
            self._mitm_begin_work("Re-broadcasting the captured message ...")
            self.background(self.chan.replay, icpt.index,
                            done=lambda _r: messagebox.showinfo(
                                "Replay", "Re-broadcast the captured message unchanged. "
                                          "A receiver that saw it before flags REPLAY."),
                            on_finally=self._mitm_end_work)

    def tamper(self):
        if not self._require_active():
            return
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        if icpt.mode != "full":
            messagebox.showinfo("Tamper demo", "Select a full-mode voice message to tamper with.")
            return
        if not icpt.recovered_audio:
            messagebox.showwarning("Break it first", "Tamper edits the REAL recovered audio. "
                                   "Press 'Factor RSA-256 & decrypt' on this message first.")
            return
        ip = self.recv_ip.get().strip()
        if not ip:
            messagebox.showwarning("Receiver IP", "Type the receiver's IP so the MITM can fetch "
                                                  "its public key to re-seal the tampered audio.")
            return
        self.chan.receiver_ip = ip
        self._mitm_begin_work("Bleeping the audio, re-sealing and sending ...")
        self.background(self.chan.tamper_full, icpt.index,
                        done=lambda n: messagebox.showinfo("Tampered & resent", (
                            f"Replaced {n} section(s) of the real audio with a bleep and re-sent it as "
                            f"'{icpt.header.get('from')}'.\n\nThe receiver CAN play it - they hear the "
                            f"sender's voice with bleeps over the altered parts - but the MITM signed "
                            f"with its own key, so the signature check fails and the message is flagged "
                            f"TAMPERED.\n\nTip: turn on 'Block delivery' first so the receiver gets only "
                            f"this tampered copy.")),
                        on_finally=self._mitm_end_work)


def main():
    ap = argparse.ArgumentParser(description="Man-in-the-middle on the broadcast channel (v2)")
    ap.add_argument("--port", type=int, default=net.BROADCAST_PORT)
    ap.add_argument("--autostart", action="store_true")
    args = ap.parse_args()
    root = tk.Tk()
    app = MitmApp(root, args.port)
    if args.autostart:
        root.after(100, app.start)
    root.mainloop()


if __name__ == "__main__":
    main()
