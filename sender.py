"""
sender.py (project v2) - run this on the SENDER laptop.

    python sender.py --name Alice

The voice message is BROADCAST onto the hotspot, so the receiver and the MITM
both pick it up. Two modes:
  * Full    - DES + AES + RSA-256(keys) + signature. Exchange keys with the
              receiver once, then broadcast. Forgery is caught by the signature.
  * Autokey - one weak cipher with a shared typed keyword. No key exchange, no
              signature. The MITM can crack it and forge in the sender's voice.
"""

from __future__ import annotations

import argparse
import os
import socket
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import audio_io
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
        self.audio: bytes | None = None
        self.last_ciphertext: bytes | None = None
        self.node_widgets = []
        self.build_header("Sender", "", "offline", code="TX")
        self._build(name)
        self._set_node_widgets(False)
        self._mode_changed()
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

        # ---- Mode (left)
        wrap, body = self.section(left, "Mode")
        wrap.pack(fill="x", pady=(0, gap))
        self.mode_var = tk.StringVar(value="full")
        self.mode_var.trace_add("write", lambda *_: self._mode_changed())
        ttk.Radiobutton(body, text="Full  ·  DES + AES + RSA-256 + signature (secure)",
                        value="full", variable=self.mode_var).pack(anchor="w")
        ttk.Radiobutton(body, text="Autokey  ·  one weak cipher, shared keyword, no signature",
                        value="autokey", variable=self.mode_var).pack(anchor="w", pady=(px(self.root, 2), 0))

        # ---- Connection (left) - the full and autokey sub-frames toggle
        wrap, body = self.section(left, "Connection")
        wrap.pack(fill="x", pady=(0, gap))
        self.full_box = ttk.Frame(body)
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

        self.auto_box = ttk.Frame(body)
        self.to_entry = labeled_entry(self.auto_box, "Receiver name", "Bob", 14, 0, 0)
        self.keyword_entry = labeled_entry(self.auto_box, "Key number", "", 20, 0, 2)
        digits_only = (self.root.register(lambda P: P.isdigit() or P == ""), "%P")
        self.keyword_entry.config(validate="key", validatecommand=digits_only)
        self.auto_ip = labeled_entry(self.auto_box, "Receiver IP", "", 16, 1, 0)
        ttk.Label(self.auto_box, style="Helper.TLabel", text=(
            "Key is a NUMBER (1-32 digits); type the SAME number on the receiver. No signature in "
            "this mode. Autokey has no key exchange, so set the Receiver IP here for it to arrive on "
            "networks that block broadcast (leave blank on a home Wi-Fi that allows broadcast).")
            ).grid(row=2, column=0, columnspan=4, sticky="w", pady=(px(self.root, 4), 0))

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

        # ---- Log (full width, bottom)
        wrap, body = self.section(main, "Encryption log")
        wrap.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(px(self.root, 4), 0))
        self.build_log(body, height=7).pack(fill="both", expand=True)

    def _set_node_widgets(self, enabled: bool):
        for w in self.node_widgets:
            w.config(state=tk.NORMAL if enabled else tk.DISABLED)

    def _mode_changed(self):
        full = self.mode_var.get() == "full"
        self.full_box.pack_forget()
        self.auto_box.pack_forget()
        (self.full_box if full else self.auto_box).pack(fill="x")
        self._update_hint()
        self.relayout()           # re-measure the scroll host so the switched panel shows at once

    def _update_hint(self):
        if not self.node:
            hint = "Step 1: type your name and press Start."
        elif self.mode_var.get() == "full" and not self.node.contacts:
            hint = "Full mode: type the receiver's IP and press Exchange keys."
        elif self.mode_var.get() == "autokey" and not self.keyword_entry.get().strip():
            hint = "Autokey mode: type a shared number (the same one is set on the receiver)."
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
        self.root.title(f"[TX] Sender — {self.node.name}")
        self.set_status(f"{self.node.name} is ready")
        self.fp_label.config(text=f"Your key fingerprint: {self.node.fingerprint}  (RSA-256)")
        self.log(f"Sender '{self.node.name}' ready. Broadcast channel UDP {net.BROADCAST_PORT}.", "ok")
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

    # ================================================================= send
    def send(self):
        if not self.node:
            return
        if not self.audio:
            messagebox.showwarning("No message", "Record or load a voice message first.")
            return
        prog = lambda sent, total: self.prog_step(self.send_prog, sent, total,
                                                  f"Broadcasting {sent} / {total} packets")
        end = lambda: self.prog_end(self.send_prog)
        if self.mode_var.get() == "full":
            if not self.contact_var.get():
                messagebox.showwarning("No receiver", "Exchange keys with the receiver first.")
                return
            self.banner.config(text="Encrypting and broadcasting (full mode)...", bg=self.accent)
            self.prog_begin(self.send_prog, 1, "Encrypting (full mode) ...")
            self.background(self.node.broadcast_voice_full, self.contact_var.get(), self.audio, prog,
                            done=lambda sealed: self._sent("full", sealed.ciphertext),
                            busy=[self.send_btn], on_finally=end)
        else:
            raw = self.keyword_entry.get().strip()
            if not (raw.isdigit() and 1 <= len(raw) <= 32):
                messagebox.showwarning("Key number", "Type a shared NUMBER of 1 to 32 digits "
                                                     "(the same number is set on the receiver).")
                return
            keyword = raw.encode()
            self.banner.config(text="Encrypting and broadcasting (autokey)...", bg=self.accent)
            self.prog_begin(self.send_prog, 1, "Encrypting (autokey) ...")
            self.background(self.node.broadcast_voice_autokey, self.to_entry.get(), self.audio, keyword,
                            self.auto_ip.get().strip(), prog,
                            done=lambda ct: self._sent("autokey", ct),
                            busy=[self.send_btn], on_finally=end)

    def _sent(self, mode, ciphertext=None):
        self.last_ciphertext = ciphertext
        self.banner.config(bg="#1E7B34" if mode == "full" else "#A35200",
                           text=("Broadcast sent. Check the RECEIVER's screen for the verdict."
                                 if mode == "full" else
                                 "Autokey broadcast sent. The receiver shows UNVERIFIED - and the "
                                 "MITM can crack this message."))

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
