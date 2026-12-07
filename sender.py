"""
sender.py (project v2) - run this on the SENDER laptop.

    python sender.py --name Alice

The voice message is BROADCAST onto the hotspot, so the receiver and the MITM
both pick it up. Full mode only: DES + AES + RSA-256(keys) + a signature. Exchange
keys with the receiver once, then broadcast. A forged or tampered message is caught
by the signature.
"""

from __future__ import annotations

import argparse
import os
import socket
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import audio_io
import live_call
import net
from crypto_layers import DATA_HOME
from gui_common import SENDER_ACCENT, TkApp, labeled_entry, px, read_port, show_histogram_window
from peer_core import PeerNode, safe_name

DATA_ROOT = DATA_HOME / "sender"


class SenderApp(TkApp):
    def __init__(self, root, name: str):
        super().__init__(root, "[TX] Sender — Secure Voice", SENDER_ACCENT)
        self.node: PeerNode | None = None
        self.recorder = audio_io.Recorder()
        self.call: live_call.CallSender | None = None
        self.audio: bytes | None = None
        self.last_ciphertext: bytes | None = None
        self.node_widgets = []
        self.build_header("Sender", "", "offline", code="TX")
        self._build(name)
        self._set_node_widgets(False)
        self._update_hint()
        self.finish_window()

    # =============================================================== layout
    def _build(self, name):
        pad, gap = px(self.root, 16), px(self.root, 16)
        main = ttk.Frame(self.scroll_host(), padding=(pad, px(self.root, 12)), style="Page.TFrame")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1, uniform="col")
        main.columnconfigure(1, weight=1, uniform="col")
        main.rowconfigure(1, weight=1)

        left = ttk.Frame(main, style="Page.TFrame")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, gap))
        right = ttk.Frame(main, style="Page.TFrame")
        right.grid(row=0, column=1, sticky="nsew")

        # ---- Identity (left)
        wrap, body = self.section(left, "Identity", "Start creates or loads your RSA-256 key pair.")
        wrap.pack(fill="x", pady=(0, gap))
        self.name_entry = labeled_entry(body, "Your name", name, 16, 0, 0, on_enter=self.start_node)
        self.start_btn = ttk.Button(body, text="Start", style="Accent.TButton", command=self.start_node)
        self.start_btn.grid(row=0, column=2, padx=(px(self.root, 6), 0))
        self.fp_label = ttk.Label(body, style="Helper.TLabel", text="")
        self.fp_label.grid(row=1, column=0, columnspan=3, sticky="w", pady=(px(self.root, 6), 0))

        # ---- Connection (left)
        wrap, body = self.section(left, "Connection",
                                  "Full mode: exchange keys with the receiver once, then send.")
        wrap.pack(fill="x", pady=(0, gap))
        self.full_box = ttk.Frame(body)
        self.full_box.pack(fill="x")
        self.peer_ip = labeled_entry(self.full_box, "Receiver IP", "", 16, 0, 0, on_enter=self.exchange_keys)
        self.peer_port = labeled_entry(self.full_box, "Port", net.DEFAULT_PEER_PORT, 6, 0, 2)
        b = ttk.Button(self.full_box, text="Exchange keys", command=self.exchange_keys)
        b.grid(row=0, column=4)
        self.node_widgets.append(b)
        ttk.Label(self.full_box, text="Send to").grid(row=1, column=0, sticky="w", pady=(px(self.root, 6), 0))
        self.contact_var = tk.StringVar()
        self.contact_box = ttk.Combobox(self.full_box, textvariable=self.contact_var,
                                        state="readonly", width=14)
        self.contact_box.grid(row=1, column=1, sticky="w", pady=(px(self.root, 6), 0))
        self.contact_label = ttk.Label(self.full_box, text="", style="Helper.TLabel")
        self.contact_label.grid(row=2, column=0, columnspan=5, sticky="w", pady=(px(self.root, 4), 0))

        # ---- Record (right)
        wrap, body = self.section(right, "Record your message")
        wrap.pack(fill="x", pady=(0, gap))
        r1 = ttk.Frame(body)
        r1.pack(fill="x")
        ttk.Label(r1, text="Length").pack(side="left", padx=(0, 6))
        self.duration_var = tk.StringVar(value="15")
        ttk.Combobox(r1, textvariable=self.duration_var, values=("5", "15", "30", "60", "90", "120"),
                     state="readonly", width=4).pack(side="left")
        ttk.Label(r1, text="seconds").pack(side="left", padx=(4, 12))
        self.rec_btn = ttk.Button(r1, text="● Record", width=16, command=self.toggle_record)
        self.rec_btn.pack(side="left")
        r2 = ttk.Frame(body)
        r2.pack(fill="x", pady=(px(self.root, 8), 0))
        ttk.Button(r2, text="Load WAV", command=self.load_wav).pack(side="left")
        ttk.Button(r2, text="▶ Play", command=self.play_mine).pack(side="left", padx=(px(self.root, 6), 0))
        ttk.Button(r2, text="■ Stop", command=audio_io.stop_playback).pack(side="left", padx=(px(self.root, 6), 0))
        self.audio_label = ttk.Label(body, text="Nothing recorded yet.", style="Helper.TLabel")
        self.audio_label.pack(anchor="w", pady=(px(self.root, 8), 0))

        # ---- Broadcast (right)
        wrap, body = self.section(right, "Encrypt & broadcast")
        wrap.pack(fill="x", pady=(0, gap))
        self.send_btn = ttk.Button(body, text="Encrypt & Broadcast", style="Accent.TButton", command=self.send)
        self.send_btn.pack(fill="x")
        self.node_widgets.append(self.send_btn)
        ttk.Button(body, text="Compare plaintext and ciphertext", command=self.show_analysis)\
            .pack(fill="x", pady=(px(self.root, 6), 0))
        self.banner = self.make_banner(body, "The verdict shows on the RECEIVER's screen.")
        self.banner.pack(fill="x", pady=(px(self.root, 10), 0))
        self.send_prog = self.make_progress(body)

        # ---- Live call (right)
        wrap, body = self.section(right, "Live call",
                                  "Phone-call mode: stream encrypted audio continuously to the selected "
                                  "receiver (separate from Encrypt & Broadcast; needs a microphone).")
        wrap.pack(fill="x", pady=(0, gap))
        cf = ttk.Frame(body)
        cf.pack(fill="x")
        self.call_btn = ttk.Button(cf, text="\U0001f4de Start call", style="Accent.TButton",
                                   command=self.start_call)
        self.call_btn.pack(side="left")
        self.end_call_btn = ttk.Button(cf, text="End call", command=self.end_call, state=tk.DISABLED)
        self.end_call_btn.pack(side="left", padx=(px(self.root, 6), 0))
        self.call_label = ttk.Label(body, text="Not in a call.", style="Helper.TLabel")
        self.call_label.pack(anchor="w", pady=(px(self.root, 8), 0))
        self.node_widgets.append(self.call_btn)

        # ---- Log (full width, bottom)
        wrap, body = self.section(main, "Encryption log")
        wrap.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(px(self.root, 4), 0))
        self.build_log(body, height=7).pack(fill="both", expand=True)

    def _set_node_widgets(self, enabled: bool):
        for w in self.node_widgets:
            w.config(state=tk.NORMAL if enabled else tk.DISABLED)

    def _update_hint(self):
        if not self.node:
            hint = "Step 1: type your name and press Start."
        elif not self.node.contacts:
            hint = "Type the receiver's IP and press Exchange keys."
        elif not self.audio:
            hint = "Record a message, or load a WAV file."
        else:
            hint = "Ready: press Encrypt and broadcast."
        self.set_hint(hint)

    # ============================================================= identity
    def start_node(self):
        if self.node:
            return
        try:
            self.node = PeerNode(self.name_entry.get(), net.DEFAULT_PEER_PORT, data_root=DATA_ROOT,
                                 log=self.log, on_contacts=lambda: self.post(self._refresh_contacts))
        except Exception as exc:
            self.start_failed(exc, DATA_ROOT)
            return
        try:
            self.node.server.start()      # listen on TCP 5001 so a peer / the MITM can fetch our key
        except OSError as exc:
            self.log(f"Key-exchange server could not bind TCP {net.DEFAULT_PEER_PORT} ({exc}); sending "
                     f"still works, but others cannot fetch this sender's key.", "warn")
        self.root.title(f"[TX] Sender — {self.node.name}")
        self.set_status(f"{self.node.name} is ready")
        self.fp_label.config(text=f"Your key fingerprint: {self.node.fingerprint}  (RSA-256)")
        self.log(f"Sender '{self.node.name}' ready. Key exchange TCP {self.node.port}, voice UDP "
                 f"{net.BROADCAST_PORT}.", "ok")
        for w in (self.name_entry, self.start_btn):
            w.config(state=tk.DISABLED)
        self._set_node_widgets(True)
        self._refresh_contacts()

    # ============================================================= full mode
    def _refresh_contacts(self, select: str | None = None):
        if not self.node:
            return
        names = sorted(self.node.contacts)
        self.contact_box["values"] = names
        if select or (names and self.contact_var.get() not in names):
            self.contact_var.set(select or names[0])
        if not names:
            self.contact_var.set("")
        c = self.node.contacts.get(self.contact_var.get())
        self.contact_label.config(
            text=f"{self.contact_var.get()} - fingerprint {c['fingerprint']}" if c
            else "No receiver yet. Exchange keys once, directly.")
        self._update_hint()

    def exchange_keys(self):
        node = self.node
        if not node:
            return
        ip = self.peer_ip.get().strip()
        if not ip:
            messagebox.showwarning("Missing IP", "Type the receiver's IP address first.")
            return
        port = read_port(self.peer_port)
        if port is None:
            return
        self.set_hint("Waiting for the receiver to compare fingerprints and press Yes...")

        def exchange():
            try:
                return node.exchange_keys(ip, port)
            finally:
                self.post(self._update_hint)

        self.background(exchange, done=lambda r: (self._refresh_contacts(r[0]), messagebox.showinfo(
            "Keys exchanged", f"Pinned receiver '{r[0]}'.\nFingerprint: {r[1]}\n\n"
            f"Check it matches {r[0]}'s screen.")))

    # ================================================================ audio
    def toggle_record(self):
        self.toggle_recording(self.recorder, self.rec_btn, "● Record",
                              on_wav=lambda wav: self._set_audio(wav, "microphone recording"),
                              on_start=lambda: (self.log("Recording ...", "step"), self._tick()))

    def _tick(self):
        if self.recorder.recording:
            limit = int(self.duration_var.get())
            if self.recorder.elapsed >= limit:
                self.toggle_record()
                return
            self.audio_label.config(text=f"● Recording {self.recorder.elapsed:4.1f} of {limit} s.",
                                    foreground="#B3261E")
            self.root.after(200, self._tick)

    def load_wav(self):
        path = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")])
        if path:
            try:
                self._set_audio(audio_io.load_wav_file(path), os.path.basename(path))
            except Exception as exc:
                messagebox.showerror("Load WAV", f"Not a usable PCM WAV file:\n{exc}")

    def _set_audio(self, wav, source):
        wav = audio_io.downsample_wav(wav, 8000)   # 8 kHz keeps a 60 s message small enough to cross the UDP channel
        self.audio = wav
        info = audio_io.wav_info(wav)
        self.audio_label.config(foreground="#1E7B34",
                                text=f"Ready: {source}, {info['seconds']:.1f} s, {len(wav):,} bytes")
        self.log(f"Message ready ({info['seconds']:.1f} s, {len(wav):,} B)", "ok")
        self._update_hint()

    def play_mine(self):
        if self.audio:
            audio_io.play_wav(self.audio)

    # ============================================================= live call
    def start_call(self):
        if not self.node or self.call:
            return
        contact = self.contact_var.get()
        if not contact:
            messagebox.showwarning("No receiver", "Exchange keys with the receiver first.")
            return
        try:
            self.call = live_call.CallSender(self.node, contact)
            self.call.start()
        except Exception as exc:
            self.call = None
            messagebox.showerror("Call failed", str(exc))
            return
        self.call_btn.config(state=tk.DISABLED)
        self.end_call_btn.config(state=tk.NORMAL)
        self.set_status(f"In a live call to {contact}")
        self._call_tick()

    def end_call(self):
        if self.call:
            self.call.stop()
            self.call = None
        self.call_btn.config(state=tk.NORMAL)
        self.end_call_btn.config(state=tk.DISABLED)
        self.call_label.config(text="Call ended.", foreground="")
        if self.node:
            self.set_status(f"{self.node.name} is ready")

    def _call_tick(self):
        if not self.call:
            return
        self.call_label.config(
            text=f"● In call to '{self.call.contact}' - epoch {self.call.epoch}, "
                 f"{self.call.seq} frames sent.", foreground="#B3261E")
        self.root.after(300, self._call_tick)

    # ================================================================= send
    def send(self):
        if not self.node:
            return
        if not self.audio:
            messagebox.showwarning("No message", "Record or load a voice message first.")
            return
        if not self.contact_var.get():
            messagebox.showwarning("No receiver", "Exchange keys with the receiver first.")
            return
        prog = lambda sent, total: self.prog_step(self.send_prog, sent, total,
                                                  f"Broadcasting {sent} / {total} packets")
        end = lambda: self.prog_end(self.send_prog)
        self.banner.config(text="Encrypting and broadcasting (full mode)...", bg=self.accent)
        self.prog_begin(self.send_prog, 1, "Encrypting (full mode) ...")
        self.background(self.node.broadcast_voice_full, self.contact_var.get(), self.audio, prog,
                        done=lambda sealed: self._sent("full", sealed.ciphertext),
                        busy=[self.send_btn], on_finally=end)

    def _sent(self, mode, ciphertext=None):
        self.last_ciphertext = ciphertext
        self.banner.config(bg="#1E7B34",
                           text="Broadcast sent. Check the RECEIVER's screen for the verdict.")

    def show_analysis(self):
        if not (self.audio and self.last_ciphertext):
            messagebox.showinfo("Chart", "Send a message first.")
            return
        show_histogram_window(self.root, "Byte frequency: plaintext voice vs. transmitted ciphertext", [
            ("Plaintext voice (WAV)", self.audio, "#3584e4"),
            ("Ciphertext on the channel", self.last_ciphertext, "#c01c28")])


def main():
    ap = argparse.ArgumentParser(description="Secure voice SENDER (v2)")
    ap.add_argument("--name", default=socket.gethostname()[:14])
    ap.add_argument("--autostart", action="store_true")
    args = ap.parse_args()
    root = tk.Tk()
    app = SenderApp(root, args.name)
    if args.autostart:
        root.after(100, app.start_node)
    root.mainloop()


if __name__ == "__main__":
    main()
