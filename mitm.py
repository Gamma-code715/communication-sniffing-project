"""
mitm.py (project v2) - run this on the MAN-IN-THE-MIDDLE laptop.

    python mitm.py

The MITM just listens on the shared broadcast voice channel (it is not a hop in
the route). It can:
  * sniff every message,
  * CRYPTANALYSE an autokey message to recover the keyword and the sender's
    voice,
  * FORGE a message - a typed sentence spoken in a mimic of the sender's voice,
    sent as the sender. In autokey mode the receiver cannot tell; in full mode
    the signature catches it.
"""

from __future__ import annotations

import argparse
import sys
import tkinter as tk
from tkinter import messagebox, ttk

import analysis
import audio_io
import net
import stt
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
        self.build_header("Interceptor", "Step 1: press Start sniffing.", "offline", code="INTERCEPT")
        self._build(port)
        self.finish_window()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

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
        main.rowconfigure(2, weight=1)

        # ---- Voice channel (full width)
        wrap, body = self.section(main, "Voice channel")
        wrap.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, gap))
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
        self.arp_start_btn = ttk.Button(sp, text="Start ARP-spoof", command=self.start_arp)
        self.arp_start_btn.pack(side="left")
        self.arp_stop_btn = ttk.Button(sp, text="Stop", command=self.stop_arp, state="disabled")
        self.arp_stop_btn.pack(side="left", padx=(6, 0))
        ttk.Label(body, style="Helper.TLabel", text=(
            "ARP-spoof puts this laptop in the path to intercept when broadcast is dropped. "
            "ARP-scan lists live devices so you can pick the Sender; the Receiver is the 'Receiver "
            "IP' field above (or Scan for receiver). Needs npcap installed and run as administrator.")
            ).grid(row=4, column=0, columnspan=6, sticky="w", pady=(px(self.root, 4), 0))

        # ---- Active attack (left)
        wrap, body = self.section(main, "Tamper & forge")
        wrap.grid(row=1, column=0, sticky="nsew", pady=(0, gap), padx=(0, gap))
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
            "Autokey: Cryptanalyse first to recover the keyword and voice. Full mode: "
            "Factor RSA-256 & decrypt first - forge and tamper re-use that recovered audio."))
        self.forge_label.grid(row=8, column=0, sticky="w", pady=(px(self.root, 6), 0))
        progf = ttk.Frame(body, style="Card.TFrame")       # pack-only host (body uses grid)
        progf.grid(row=9, column=0, sticky="ew")
        self.mitm_prog = self.make_progress(progf)

        # ---- Intercepted traffic (right)
        wrap, body = self.section(main, "Intercepted messages")
        wrap.grid(row=1, column=1, sticky="nsew", pady=(0, gap))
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
            [("\U0001f513 Cryptanalyse (autokey)", self.cryptanalyse), ("Brute-force (full)", self.brute_force),
             ("Try RSA with my key", self.try_rsa)],
        ]
        for r, row in enumerate(rows):
            for c, (text, cmd) in enumerate(row):
                ttk.Button(bf, text=text, command=cmd).grid(row=r, column=c, padx=(0, 6), pady=2, sticky="ew")
        self.break_rsa_btn = ttk.Button(bf, text="\U0001f4a5 Factor RSA-256 & decrypt (full mode)",
                                        command=self.break_rsa_full)
        self.break_rsa_btn.grid(row=len(rows), column=0, columnspan=3, padx=(0, 6), pady=(2, 0), sticky="ew")
        self.hex_box = tk.Text(body, height=6, font=("Consolas", 9), bg=CONSOLE_BG, fg=INK, relief="flat",
                               borderwidth=0, highlightthickness=1, highlightbackground=BORDER,
                               padx=px(self.root, 10), pady=px(self.root, 8))
        self.hex_box.insert("1.0", "Select a message to see what the attacker captured.")
        self.hex_box.grid(row=2, column=0, sticky="ew", pady=(px(self.root, 8), 0))

        # ---- Attacker log (full width)
        wrap, body = self.section(main, "Attacker log")
        wrap.grid(row=2, column=0, columnspan=2, sticky="nsew")
        self.build_log(body, height=6).pack(fill="both", expand=True)
        self._apply_mode()

    def _apply_mode(self):
        """Passive = observe + decrypt only. Active = also tamper/forge/replay."""
        active = self.attack_mode.get() == "active"
        state = (tk.NORMAL if active else tk.DISABLED)
        for btn in (self.forge_ai_btn, self.forge_full_btn, self.replay_btn, self.tamper_btn,
                    self.rec_forge_btn, self.block_chk):
            btn.config(state=state)
        if not active:                          # blocking is an active attack; turn it off in Passive
            self.block_var.set(False)
            if self.chan:
                self.chan.set_block(False)
        if active:
            self.mode_label.config(text="ACTIVE: you can crack a message, then forge or replay "
                                        "one onto the channel as the sender.")
            self.forge_label.config(text="Cryptanalyse an autokey message first - that recovers "
                                         "the keyword and a sample of the sender's voice.")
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
            self.log("Playing the DECRYPTED voice (recovered by cryptanalysis).", "bad")
        else:
            audio_io.play_wav(audio_io.bytes_as_noise_wav(icpt.ciphertext))
            self.log("Playing the ciphertext as audio -> static. Crack it first to hear the voice.", "warn")

    def stats(self):
        icpt = self._selected()
        if icpt:
            show_histogram_window(self.root, "Statistical view of the intercepted message",
                                  [("Intercepted bytes", icpt.ciphertext, "#c01c28")])

    def cryptanalyse(self):
        icpt = self._selected()
        if not icpt or not self.chan:
            return
        self.background(self.chan.cryptanalyse, icpt.index,
                        done=lambda summary: (self._update_row(icpt),
                                              messagebox.showinfo("Cryptanalysis", summary)))

    def brute_force(self):
        icpt = self._selected()
        if not icpt:
            return
        if icpt.mode != "full":
            messagebox.showinfo("Brute force", "This is an autokey message - use Cryptanalyse instead.")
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
            messagebox.showinfo("Factor RSA", "Select a FULL-mode message. Autokey has no RSA to "
                                              "factor - use Cryptanalyse for autokey.")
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
                        done=lambda path: (self._update_row(icpt), messagebox.showinfo(
                            "Full mode BROKEN", f"Factored the RSA, recovered the DES+AES keys, and "
                            f"decrypted the voice.\nSaved: {path}\n\nSelect the message and press "
                            f"'\U0001f3a7 Listen in' to play the real decrypted voice.")))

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
        if icpt.recovered_keyword is None:
            messagebox.showwarning("Crack first", "Cryptanalyse this autokey message first to "
                                                  "recover the keyword and the sender's voice.")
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
                                   "Cryptanalyse (autokey) or Factor RSA-256 (full) on this message "
                                   "first, so I have the sender's voice to clone.")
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
            messagebox.showinfo("Tamper demo", (
                "Select a FULL-mode message. Autokey has no signature to defeat - "
                "use 'Forge AI voice' for autokey instead."))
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
