"""
receiver.py - run this on the RECEIVER laptop.

    python receiver.py --name Bob

Listens on port 5001 for:
  * the sender's one-time public-key exchange (the sender's key is pinned),
  * voice messages: verify RSA signature -> RSA -> AES -> DES -> play.
Messages that were modified, forged or replayed by the MITM are flagged.
"""

from __future__ import annotations

import argparse
import os
import socket
import tkinter as tk
from tkinter import messagebox, ttk

import audio_io
import live_call
import net
from crypto_layers import DATA_HOME
from gui_common import (MUTED, RECEIVER_ACCENT, STATUS_COLORS, TkApp, labeled_entry, px,
                        read_port)
from peer_core import STATUS_OTHER, STATUS_TAMPERED, STATUS_VERIFIED, PeerNode

DATA_ROOT = DATA_HOME / "receiver"


class ReceiverApp(TkApp):
    def __init__(self, root, name: str, port: int):
        super().__init__(root, "[RX] Receiver — Secure Voice", RECEIVER_ACCENT)
        self.node: PeerNode | None = None
        self.call_rx: live_call.CallReceiver | None = None
        self._call_listening = False
        self.msg_by_iid = {}
        self.build_header("Receiver", "Step 1: type your name and press Start listening.",
                          "offline", code="RX")
        self._build(name, port)
        self.finish_window()

    # =============================================================== layout
    def _build(self, name, port):
        pad, gap = px(self.root, 16), px(self.root, 14)
        main = ttk.Frame(self.scroll_host(), padding=(pad, px(self.root, 12)), style="Page.TFrame")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(3, weight=2)
        main.rowconfigure(4, weight=1)

        # ---- Identity
        wrap, body = self.section(main, "Identity",
                                  "Start opens the TCP key-exchange port and the UDP voice channel.")
        wrap.grid(row=0, column=0, sticky="ew", pady=(0, gap))
        self.name_entry = labeled_entry(body, "Your name", name, 16, 0, 0, on_enter=self.start_node)
        self.port_entry = labeled_entry(body, "Port", port, 6, 0, 2, on_enter=self.start_node)
        self.start_btn = ttk.Button(body, text="Start listening", style="Accent.TButton",
                                    command=self.start_node)
        self.start_btn.grid(row=0, column=4)
        self.fp_label = ttk.Label(body, style="Helper.TLabel", text="")
        self.fp_label.grid(row=1, column=0, columnspan=6, sticky="w", pady=(px(self.root, 6), 0))
        ttk.Label(body, style="Helper.TLabel", text=(
            "Full mode only: a message is trusted only if its signature matches the sender's "
            "pinned key.")).grid(row=2, column=0, columnspan=6, sticky="w", pady=(px(self.root, 6), 0))

        # ---- Trusted senders
        wrap, body = self.section(main, "Trusted senders",
                                  "Added when a sender presses Exchange keys. Only messages signed "
                                  "by these keys count as verified.")
        wrap.grid(row=1, column=0, sticky="ew", pady=(0, gap))
        body.columnconfigure(0, weight=1)
        cols = ("name", "ip", "fingerprint")
        self.contacts_tree = ttk.Treeview(body, columns=cols, show="headings", height=2, selectmode="browse")
        for c, title, w in zip(cols, ("Name", "IP", "Fingerprint"), (120, 130, 320)):
            self.contacts_tree.heading(c, text=title)
            self.contacts_tree.column(c, width=px(self.root, w), anchor="w")
        self.contacts_tree.grid(row=0, column=0, sticky="ew")
        self.forget_btn = ttk.Button(body, text="Forget", command=self.forget_contact, state=tk.DISABLED)
        self.forget_btn.grid(row=0, column=1, sticky="n", padx=(px(self.root, 8), 0))

        # ---- Live call
        wrap, body = self.section(main, "Live call",
                                  "A phone-call-style stream plays here when a trusted sender starts a "
                                  "call. Each epoch's session keys are signature-verified; lost frames "
                                  "are skipped, never fatal.")
        wrap.grid(row=2, column=0, sticky="ew", pady=(0, gap))
        self.call_banner = self.make_banner(body, "No live call. Listening on the call channel.")
        self.call_banner.pack(fill="x")
        self.end_call_btn = ttk.Button(body, text="End call", command=self._toggle_call_listen,
                                       state="disabled")
        self.end_call_btn.pack(anchor="w", pady=(px(self.root, 8), 0))
        # Demo option: hear that the call is only noise without the keys, then reveal the decrypted audio.
        cf = ttk.Frame(body)
        cf.pack(anchor="w", pady=(px(self.root, 6), 0))
        self.call_encrypted = tk.BooleanVar(value=False)
        self.encrypted_chk = ttk.Checkbutton(cf, text="Listen to the raw encrypted audio (no decryption)",
                                              variable=self.call_encrypted,
                                              command=self._on_encrypted_toggle, state="disabled")
        self.encrypted_chk.pack(side="left")
        self.decrypt_btn = ttk.Button(cf, text="Start live decryption",
                                      command=self._start_decryption, state="disabled")
        self.decrypt_btn.pack(side="left", padx=(px(self.root, 8), 0))

        # ---- Inbox
        wrap, body = self.section(main, "Inbox")
        wrap.grid(row=3, column=0, sticky="nsew", pady=(0, gap))
        body.columnconfigure(0, weight=1)
        body.rowconfigure(1, weight=1)
        self.banner = self.make_banner(body, "Nothing received yet.")
        self.banner.config(font=("Segoe UI Semibold", 11))
        self.banner.grid(row=0, column=0, sticky="ew", pady=(0, px(self.root, 8)))
        cols = ("time", "from", "status", "length", "arrived from")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", height=4, selectmode="browse")
        for c, w in zip(cols, (80, 110, 140, 80, 130)):
            self.tree.heading(c, text=c.capitalize())
            self.tree.column(c, width=px(self.root, w), anchor="w")
        for status, color in STATUS_COLORS.items():
            self.tree.tag_configure(status, foreground=color)
        self.tree.grid(row=1, column=0, sticky="nsew")
        self.tree.bind("<Double-1>", lambda e: self.play_selected())
        bf = ttk.Frame(body)
        bf.grid(row=2, column=0, sticky="ew", pady=(px(self.root, 8), 0))
        ttk.Button(bf, text="▶ Play selected", command=self.play_selected).pack(side="left")
        ttk.Button(bf, text="■ Stop", command=audio_io.stop_playback).pack(side="left", padx=(px(self.root, 6), 0))
        ttk.Button(bf, text="Details", command=self.show_details).pack(side="left", padx=(px(self.root, 6), 0))
        ttk.Button(bf, text="Open folder", command=self.open_folder).pack(side="left", padx=(px(self.root, 6), 0))
        self.autoplay = tk.BooleanVar(value=True)
        ttk.Checkbutton(bf, text="Play verified messages automatically", variable=self.autoplay)\
            .pack(side="right")
        progf = ttk.Frame(body, style="Card.TFrame")       # pack-only host (body itself uses grid)
        progf.grid(row=3, column=0, sticky="ew")
        self.recv_prog = self.make_progress(progf)
        self._recv_mid = None

        # ---- Log
        wrap, body = self.section(main, "Decryption log")
        wrap.grid(row=4, column=0, sticky="nsew")
        self.build_log(body, height=6).pack(fill="both", expand=True)

    # ============================================================= identity
    def start_node(self):
        if self.node:
            return
        port = read_port(self.port_entry)
        if port is None:
            return
        try:
            self.node = PeerNode(self.name_entry.get(), port,
                                 data_root=DATA_ROOT, log=self.log,
                                 on_message=lambda m: self.post(self._on_message, m),
                                 on_contacts=lambda: self.post(self._refresh_contacts),
                                 approve_contact=self._approve_sender)
            self.node.start()
            self.node.channel.on_progress = self._recv_progress   # show incoming-message reassembly
            try:
                self.call_rx = live_call.CallReceiver(self.node)
                self.call_rx.start()
                self._apply_call_mode()
                self._call_listening = True
            except Exception as exc:                               # call channel optional; never block
                self.log(f"Live-call channel unavailable: {exc}", "warn")
        except OSError as exc:
            self.node = None
            messagebox.showerror("Cannot listen", f"Port {port} is not available:\n{exc}")
            return
        except Exception as exc:
            self.node = None
            self.start_failed(exc, DATA_ROOT)
            return
        self.root.title(f"[RX] Receiver — {self.node.name}")
        self.set_status(f"Listening on {self.node.port}")
        self.set_hint(f"Tell the sender to use IP {net.primary_ip()} (key exchange port "
                      f"{self.node.port}). The voice arrives on the broadcast channel.")
        self.fp_label.config(text=f"Your key fingerprint: {self.node.fingerprint}  (RSA-256)")
        self.banner.config(text="Listening on the voice channel. New messages appear here.",
                           bg="#0B0D11", fg="#8A93A3")
        for w in (self.name_entry, self.port_entry, self.start_btn):
            w.config(state=tk.DISABLED)
        self.forget_btn.config(state=tk.NORMAL)
        if self._call_listening:
            self.end_call_btn.config(state=tk.NORMAL)
            self.encrypted_chk.config(state=tk.NORMAL)
            self.decrypt_btn.config(state=tk.NORMAL)
        self._refresh_contacts()
        self._call_tick()

    def _toggle_call_listen(self):
        """End call = stop listening to / playing the live call (hang up). Listen for calls = resume."""
        if not self.node:
            return
        if self._call_listening:
            if self.call_rx:
                self.call_rx.stop()
                self.call_rx = None
            self._call_listening = False
            self.end_call_btn.config(text="Listen for calls")
            self.encrypted_chk.config(state="disabled")
            self.decrypt_btn.config(state="disabled")
            self.call_banner.config(text="Call ended - not listening on the call channel.",
                                    bg="#0B0D11", fg="#8A93A3")
        else:
            try:
                self.call_rx = live_call.CallReceiver(self.node)
                self.call_rx.start()
                self._apply_call_mode()
            except Exception as exc:
                self.log(f"Could not start listening for calls: {exc}", "warn")
                return
            self._call_listening = True
            self.end_call_btn.config(text="End call")
            self.encrypted_chk.config(state=tk.NORMAL)
            self.decrypt_btn.config(state=tk.NORMAL)
            self.call_banner.config(text="Listening on the call channel.", bg="#0B0D11", fg="#8A93A3")

    def _apply_call_mode(self):
        """Push the current demo mode (encrypted vs decrypting) to the live receiver."""
        if self.call_rx:
            self.call_rx.set_decrypt(not self.call_encrypted.get())

    def _on_encrypted_toggle(self):
        self._apply_call_mode()
        if self.call_encrypted.get():
            self.log("Playing the RAW ENCRYPTED call audio (noise) - decryption is OFF.", "warn")
        else:
            self.log("Live decryption ON - playing the decrypted call.", "ok")

    def _start_decryption(self):
        """The button: turn decryption on and reveal the clear audio."""
        self.call_encrypted.set(False)
        self._apply_call_mode()
        self.log("Live decryption started - playing the decrypted call.", "ok")

    def _call_tick(self):
        rx = self.call_rx
        if self._call_listening and rx and rx.active:
            s = rx.status()
            if not s["decrypt"]:
                self.call_banner.config(
                    bg="#3A1D1D", fg="#FF6B6B",
                    text=f"● LIVE call from '{s['sender']}' - playing the RAW ENCRYPTED audio "
                         f"({s['encrypted']} frames of noise). Click \"Start live decryption\".")
            else:
                self.call_banner.config(
                    bg=STATUS_COLORS.get(STATUS_VERIFIED, MUTED), fg="#0A0E14",
                    text=f"● LIVE call from '{s['sender']}' - VERIFIED (epoch {s['epoch']}).  "
                         f"{s['played']} frames played, {s['lost']} lost.")
        if self.node:
            self.root.after(500, self._call_tick)

    def _recv_progress(self, mid, received, total):
        """Called from the listener thread as a message reassembles; show a receive meter.
        Short messages only fire once (at completion), so they never flash a bar."""
        self.post(self._recv_progress_ui, mid, received, total)

    def _recv_progress_ui(self, mid, received, total):
        if received >= total:
            self._recv_mid = None
            self.prog_end(self.recv_prog)
            return
        if self._recv_mid != mid:
            self._recv_mid = mid
            self._prog_begin(self.recv_prog, total)
        self._prog_step(self.recv_prog, received, total, f"Receiving {received} / {total} packets ...")

    # ======================================================= trusted senders
    def _approve_sender(self, name: str, ip: str, fp: str) -> bool:
        """Called from the network thread for a NEW sender; the user decides."""
        ok = self.ask_from_thread("New sender wants to exchange keys", (
            f"'{name}' at {ip} wants to become a trusted sender.\n\n"
            f"Their key fingerprint:\n{fp}\n\n"
            f"Only press Yes if this matches the fingerprint on {name}'s screen. "
            f"An attacker can claim any name.\n\n"
            f"Answer within one minute, or ask the sender to press Exchange keys again."))
        self.log(f"New sender '{name}' ({ip}) {'accepted' if ok else 'rejected'}: {fp}",
                 "ok" if ok else "bad")
        return ok

    def _refresh_contacts(self):
        self.contacts_tree.delete(*self.contacts_tree.get_children())
        if not self.node:
            return
        for name, c in sorted(self.node.contacts.items()):
            self.contacts_tree.insert("", "end", iid=name, values=(name, c["ip"], c["fingerprint"]))

    def forget_contact(self):
        sel = self.contacts_tree.selection()
        if self.node and sel and messagebox.askyesno("Forget sender", f"Remove the pinned key of '{sel[0]}'?"):
            self.node.forget_contact(sel[0])
            self.log(f"Forgot sender '{sel[0]}'", "warn")
            self._refresh_contacts()

    # ================================================================ inbox
    def _on_message(self, msg):
        dur = f"{msg.duration:.1f} s" if msg.duration else "-"
        iid = self.tree.insert("", 0, values=(msg.received_at, msg.sender, msg.status, dur, msg.from_addr),
                               tags=(msg.status,))
        self.msg_by_iid[iid] = msg
        self.tree.selection_set(iid)
        icon = "✔" if msg.status == STATUS_VERIFIED else "⚠"
        self.banner.config(bg=STATUS_COLORS.get(msg.status, MUTED), fg="#0A0E14",
                           text=f"{icon} {msg.status}: message from '{msg.sender}'\n{msg.detail}")
        if msg.status == STATUS_VERIFIED:
            if self.autoplay.get() and msg.audio:
                audio_io.play_wav(msg.audio)
        elif msg.status == STATUS_OTHER:
            pass    # genuine message addressed to someone else: show it quietly, no alarm
        else:
            self.root.bell()
            messagebox.showwarning(f"{msg.status} message", (
                f"{msg.detail}\n\nClaimed sender: {msg.sender}\nArrived from: {msg.from_addr}\n\n"
                f"{self._digest_text(msg)}\n\n"
                f"You can still play it (marked UNTRUSTED) to hear what was changed."))

    @staticmethod
    def _digest_text(msg) -> str:
        """Original vs. arrived SHA-256, split in two lines each so the popup stays narrow."""
        def two_lines(h):
            return f"  {h[:32]}\n  {h[32:]}" if h else "  (not included by the sender)"
        same = msg.original_digest == msg.digest_hex
        if not same:
            verdict = "Digests DIFFER: the content was changed on the way."
        elif msg.signature_ok:   # only a valid signature proves the stated digest is the sender's
            verdict = "Digests match: the content is unchanged."
        else:
            verdict = ("The digests look equal, but the signature does not match. The stated "
                       "original digest was itself changed, or it is not from this sender.")
        return (f"Original digest (SHA-256 the sender signed):\n{two_lines(msg.original_digest)}\n"
                f"Digest of the message that arrived:\n{two_lines(msg.digest_hex)}\n{verdict}")

    def _selected(self):
        sel = self.tree.selection()
        return self.msg_by_iid.get(sel[0]) if sel else None

    def play_selected(self):
        msg = self._selected()
        if not msg:
            return
        if not msg.audio:
            messagebox.showinfo("Play", f"This message could not be decrypted:\n{msg.error}")
            return
        # A TAMPERED message may contain altered audio; play it quietly.
        quiet = msg.status == STATUS_TAMPERED
        if msg.status != STATUS_VERIFIED:
            self.log(f"Playing UNTRUSTED ({msg.status}) content{' at 30% volume' if quiet else ''}", "warn")
        audio_io.play_wav(msg.audio, volume=0.3 if quiet else 1.0)

    def show_details(self):
        msg = self._selected()
        if msg:
            messagebox.showinfo("Message details", (
                f"Status: {msg.status}\n{msg.detail}\n\nClaimed sender: {msg.sender}\n"
                f"Arrived from IP: {msg.from_addr}\nMessage id: {msg.msg_id}\n"
                f"Signature valid: {msg.signature_ok}\nCiphertext: {msg.ciphertext_size:,} bytes\n"
                f"\n{self._digest_text(msg)}\n\nSaved as: {msg.saved_path}"))

    def open_folder(self):
        if self.node:
            path = self.node.dir / "received"
            path.mkdir(parents=True, exist_ok=True)
            os.startfile(path) if hasattr(os, "startfile") else messagebox.showinfo("Folder", str(path))


def main():
    ap = argparse.ArgumentParser(description="Secure voice RECEIVER")
    ap.add_argument("--name", default=socket.gethostname()[:14])
    ap.add_argument("--port", type=int, default=net.DEFAULT_PEER_PORT)
    ap.add_argument("--autostart", action="store_true")
    args = ap.parse_args()
    root = tk.Tk()
    app = ReceiverApp(root, args.name, args.port)
    if args.autostart:
        root.after(100, app.start_node)
    root.mainloop()


if __name__ == "__main__":
    main()
