"""
gui_common.py - the shared "Cryptographic Signal Lab" theme + helpers for
sender.py, receiver.py and mitm.py.

One dark visual system, three role signatures:
  * obsidian window (BG) with elevated card panels (CARD) and 1px borders
  * recessed dark inputs / consoles (CONSOLE_BG), Consolas for every value
  * uppercase micro-labels for sections, a dark terminal log
  * per role: a 4px top accent bar, a monospace pill badge, an accent colour
    (Sender = cyan, Receiver = emerald, MITM = amber + red for attacks)

Only the presentation lives here. Network threads never touch widgets: they
post callbacks to a queue the Tk main loop drains every 60 ms.
"""

from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import analysis

try:  # sharp (not blurry) text on laptops with 125-150% display scaling
    import ctypes
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

# ---- surfaces --------------------------------------------------------------
BG, CARD, BORDER, CONSOLE_BG = "#0F1115", "#171A21", "#262B36", "#0B0D11"
INK, MUTED, FIELD = "#E6E9EF", "#8A93A3", "#0B0D11"
BTN, BTN_HOVER, DOT_IDLE = "#20242E", "#2A313D", "#4B5563"
PILL_INK = "#0A0E14"                       # dark text on a bright accent pill/button

# ---- role accents ----------------------------------------------------------
SENDER_ACCENT, RECEIVER_ACCENT, MITM_ACCENT = "#38BDF8", "#10B981", "#F59E0B"
DANGER = "#EF4444"

# ---- type ------------------------------------------------------------------
UI, UI_SEMI = ("Segoe UI", 10), ("Segoe UI Semibold", 10)
TITLE_FONT = ("Segoe UI Semibold", 14)
MICRO = ("Segoe UI Semibold", 8)           # uppercase section micro-labels
MONO, MONO_S = ("Consolas", 10), ("Consolas", 9)

LEVEL_COLORS = {"info": INK, "step": "#38BDF8", "ok": "#10B981",
                "warn": "#F59E0B", "bad": "#EF4444", "dim": MUTED}
STATUS_COLORS = {"VERIFIED": "#10B981", "TAMPERED": "#EF4444",
                 "REPLAY": "#EF4444", "UNKNOWN SENDER": "#F59E0B",
                 "UNVERIFIED": "#F59E0B", "OTHER RECIPIENT": "#64748B"}
# kept for callers that still import them
FONT, FONT_SEMI, FONT_HEAD = UI, UI_SEMI, ("Segoe UI Semibold", 11)


def mix(c1: str, c2: str, t: float) -> str:
    """Blend two hex colours: t=0 gives c1, t=1 gives c2."""
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02X}" for x, y in zip(a, b))


def px(widget, n: float) -> int:
    """n pixels at 100% scaling, converted to this screen's scaling."""
    return int(n * widget.winfo_fpixels("1i") / 96)


def apply_theme(root, accent: str) -> None:
    s = ttk.Style(root)
    s.theme_use("clam")
    root.configure(bg=BG)
    flat = dict(bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD)
    # widgets default to CARD so they match the panels they sit in
    s.configure(".", background=CARD, foreground=INK, font=UI, focuscolor=accent, **flat)
    s.configure("TFrame", background=CARD)
    s.configure("Page.TFrame", background=BG)                 # the window / gaps between cards
    s.configure("Card.TFrame", background=CARD)
    s.configure("TLabel", background=CARD, foreground=INK, font=UI)
    s.configure("Micro.TLabel", background=CARD, foreground=MUTED, font=MICRO)
    s.configure("Helper.TLabel", background=CARD, foreground=MUTED, font=("Segoe UI", 9))
    s.configure("Value.TLabel", background=CARD, foreground=INK, font=MONO_S)
    s.configure("Muted.TLabel", background=CARD, foreground=MUTED)

    s.configure("TButton", background=BTN, foreground=INK, font=UI, padding=(14, 8),
                relief="flat", bordercolor=BORDER, lightcolor=BTN, darkcolor=BTN)
    s.map("TButton", background=[("disabled", CARD), ("pressed", BTN_HOVER), ("active", BTN_HOVER)],
          foreground=[("disabled", MUTED)], bordercolor=[("focus", accent)])
    for name, col in (("Accent.TButton", accent), ("Danger.TButton", DANGER)):
        s.configure(name, background=col, foreground=PILL_INK, font=UI_SEMI, padding=(16, 9),
                    relief="flat", bordercolor=col, lightcolor=col, darkcolor=col)
        s.map(name, background=[("disabled", "#2A313D"), ("pressed", mix(col, "#000000", .18)),
                                ("active", mix(col, "#FFFFFF", .12))],
              foreground=[("disabled", MUTED)], bordercolor=[("disabled", "#2A313D")],
              lightcolor=[("disabled", "#2A313D")], darkcolor=[("disabled", "#2A313D")])

    for w in ("TEntry", "TCombobox"):
        s.configure(w, fieldbackground=FIELD, foreground=INK, insertcolor=INK, font=MONO,
                    padding=5, bordercolor=BORDER, arrowcolor=MUTED, background=BTN,
                    lightcolor=BORDER, darkcolor=BORDER)
        s.map(w, bordercolor=[("focus", accent)], lightcolor=[("focus", accent)],
              fieldbackground=[("readonly", FIELD), ("disabled", CARD)],
              foreground=[("disabled", MUTED)], selectbackground=[("readonly", mix(accent, BG, .5))])
    root.option_add("*TCombobox*Listbox.background", FIELD)
    root.option_add("*TCombobox*Listbox.foreground", INK)
    root.option_add("*TCombobox*Listbox.selectBackground", mix(accent, BG, .45))
    root.option_add("*TCombobox*Listbox.font", MONO)

    # Radio / check: clam's indicator only changes with a subtle bevel between
    # selected and not, which is nearly invisible on a dark theme. So we drive
    # it with colour - a bright accent-filled bullet when selected, a hollow dark
    # one when not - AND light up the option's label in the accent colour. Either
    # cue alone makes the active choice obvious; together they are unmistakable.
    for w in ("TRadiobutton", "TCheckbutton"):
        s.configure(w, background=CARD, foreground=INK, font=UI, padding=(2, 4),
                    indicatorcolor=FIELD, bordercolor=MUTED,
                    lightcolor=CARD, darkcolor=CARD, focuscolor=CARD)
        s.map(w,
              background=[("active", CARD)],
              foreground=[("selected", accent), ("active", INK), ("disabled", MUTED)],
              indicatorcolor=[("disabled", BORDER), ("selected", accent), ("!selected", CARD)],
              bordercolor=[("selected", accent), ("!selected", MUTED), ("active", accent)])

    s.configure("TSeparator", background=BORDER)
    s.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=INK,
                bordercolor=BORDER, font=MONO_S, rowheight=px(root, 27), relief="flat")
    s.map("Treeview", background=[("selected", mix(accent, BG, .55))], foreground=[("selected", INK)])
    s.configure("Treeview.Heading", background=CARD, foreground=MUTED, font=MICRO, relief="flat",
                padding=(8, 6), bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD)
    s.map("Treeview.Heading", background=[("active", BTN)])
    s.configure("TScrollbar", troughcolor=BG, background=BTN, bordercolor=BG, arrowcolor=MUTED,
                lightcolor=BG, darkcolor=BG, relief="flat")
    s.map("TScrollbar", background=[("active", BTN_HOVER)], arrowcolor=[("active", INK)])
    s.configure("Horizontal.TProgressbar", troughcolor=CONSOLE_BG, background=accent,
                bordercolor=BORDER, lightcolor=accent, darkcolor=accent, thickness=px(root, 10))


class TkApp:
    def __init__(self, root: tk.Tk, title: str, accent: str = SENDER_ACCENT):
        self.root = root
        self.accent = accent
        root.title(title)
        self._q: queue.Queue = queue.Queue()
        apply_theme(root, accent)
        root.after(60, self._pump)

    # ------------------------------------------------------------ top bar
    def build_header(self, role: str, hint: str, status: str, code: str = "") -> None:
        """A 4px accent bar, a role pill + title, a status dot, and a slim
        bottom status bar. `code` is the role tag shown in the pill (TX/RX/...)."""
        a = self.accent
        tk.Frame(self.root, bg=a, height=px(self.root, 4)).pack(fill="x", side="top")
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", side="top")
        inner = tk.Frame(bar, bg=BG)
        inner.pack(fill="x", padx=px(self.root, 16), pady=(px(self.root, 12), px(self.root, 10)))
        if code:
            tk.Label(inner, text=f" {code} ", bg=a, fg=PILL_INK,
                     font=("Consolas", 9, "bold")).pack(side="left", padx=(0, px(self.root, 10)))
        tk.Label(inner, text=role, bg=BG, fg=INK, font=TITLE_FONT).pack(side="left")
        self.status_text = tk.Label(inner, text=status, bg=BG, fg=MUTED, font=MONO_S)
        self.status_text.pack(side="right")
        self.dot = tk.Label(inner, text="●", bg=BG, fg=DOT_IDLE, font=("Segoe UI", 10))
        self.dot.pack(side="right", padx=(0, px(self.root, 7)))
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x", side="top")

        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x", side="bottom")
        self.status_bar = tk.Label(self.root, text=hint, anchor="w", bg=BG, fg=MUTED,
                                   font=MONO_S, padx=px(self.root, 16), pady=px(self.root, 6))
        self.status_bar.pack(fill="x", side="bottom")

    def set_hint(self, text: str) -> None:
        self.status_bar.config(text=text, fg=MUTED, bg=BG)

    def set_status(self, text: str) -> None:
        self.status_text.config(text=text)
        self.dot.config(fg=self.accent)          # a coloured dot = the app is live

    # ------------------------------------------------------ section cards
    def section(self, parent, title: str, helper: str = ""):
        """A bordered card: an uppercase micro-label, a divider, then a body.
        Returns (card, body) - place `card` in the layout, put content in `body`."""
        card = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightcolor=BORDER,
                        highlightthickness=1, bd=0)
        inner = ttk.Frame(card, style="Card.TFrame", padding=(px(self.root, 14), px(self.root, 12)))
        inner.pack(fill="both", expand=True)
        ttk.Label(inner, text=title.upper(), style="Micro.TLabel").pack(anchor="w")
        ttk.Separator(inner, orient="horizontal").pack(fill="x", pady=(px(self.root, 6), 0))
        if helper:
            ttk.Label(inner, text=helper, style="Helper.TLabel", wraplength=px(self.root, 440),
                      justify="left").pack(anchor="w", pady=(px(self.root, 8), 0))
        body = ttk.Frame(inner, style="Card.TFrame", padding=(0, px(self.root, 10), 0, 0))
        body.pack(fill="both", expand=True)
        return card, body

    def make_banner(self, parent, text: str) -> tk.Label:
        """A prominent inline banner (the Receiver's verdict); the app recolours it."""
        return tk.Label(parent, text=text, font=("Segoe UI Semibold", 11), fg=MUTED, bg=CONSOLE_BG,
                        pady=px(self.root, 11), padx=px(self.root, 14),
                        wraplength=px(self.root, 560), justify="left", anchor="w",
                        highlightbackground=BORDER, highlightthickness=1, bd=0)

    def scroll_host(self):
        """A viewport that fills the window between the header and the status bar.
        Content fits the WIDTH (never scrolls sideways); when the content is
        taller than the window it SCROLLS vertically, and when the window is
        taller than the content the content stretches to fill it (so lists and
        logs keep expanding as before). This is what lets every app stay usable
        on short, tall, small or oddly shaped screens. Returns the frame to build
        the app's content into."""
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True)
        outer.rowconfigure(0, weight=1)
        outer.columnconfigure(0, weight=1)
        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0, bd=0)
        vbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        hbar = ttk.Scrollbar(outer, orient="horizontal", command=canvas.xview)
        canvas.configure(yscrollcommand=vbar.set, xscrollcommand=hbar.set)
        canvas.grid(row=0, column=0, sticky="nsew")
        vbar.grid(row=0, column=1, sticky="ns")              # vertical bar always present
        inner = ttk.Frame(canvas, style="Page.TFrame")
        win = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _layout(_e=None):
            # Never shrink content below its natural size (so nothing is clipped);
            # when the window is BIGGER than the content, stretch to fill it (so
            # lists/logs keep expanding). Scroll whenever content exceeds the view.
            rw, rh = inner.winfo_reqwidth(), inner.winfo_reqheight()
            cw, ch = canvas.winfo_width(), canvas.winfo_height()
            W, H = max(rw, cw), max(rh, ch)
            canvas.itemconfigure(win, width=W, height=H)
            canvas.configure(scrollregion=(0, 0, W, H))
            if rw > cw:                                      # show the sideways bar only when needed
                hbar.grid(row=1, column=0, sticky="ew")
            else:
                hbar.grid_remove()

        inner.bind("<Configure>", _layout)
        canvas.bind("<Configure>", _layout)

        def _wheel(e):
            try:
                cls = e.widget.winfo_class()
            except Exception:
                cls = ""
            if cls in ("Text", "Treeview", "Listbox", "TCombobox", "Canvas"):
                return                     # inner scrollables keep their own wheel
            if inner.winfo_reqheight() > canvas.winfo_height():
                canvas.yview_scroll(-1 if e.delta > 0 else 1, "units")

        canvas.bind_all("<MouseWheel>", _wheel)
        self._scroll_canvas, self._scroll_inner = canvas, inner
        self._scroll_layout = _layout        # so relayout() can re-run it after content changes
        return inner

    def relayout(self) -> None:
        """Recompute the scroll viewport after content is shown/hidden (e.g. the sender's
        full/autokey panels, or a progress bar appearing). Without this, a frame packed into
        the canvas-embedded host is not re-measured until the window is resized - which is why
        switching mode used to need a minimize/maximize to appear."""
        if getattr(self, "_scroll_inner", None) is None:
            return
        self.root.update_idletasks()
        getattr(self, "_scroll_layout", lambda: None)()

    def finish_window(self) -> None:
        """Size the window to its content, but never larger than the screen. With a
        scroll_host, anything that does not fit is reachable by scrolling."""
        r = self.root
        canvas = getattr(self, "_scroll_canvas", None)
        inner = getattr(self, "_scroll_inner", None)
        if canvas is not None and inner is not None:
            r.update_idletasks()                       # let the content request its size
            canvas.config(width=inner.winfo_reqwidth(), height=inner.winfo_reqheight())
        r.update_idletasks()
        sw, sh = r.winfo_screenwidth(), r.winfo_screenheight()
        w = min(r.winfo_reqwidth(), sw - px(r, 40))
        h = min(r.winfo_reqheight(), sh - px(r, 80))
        r.geometry(f"{w}x{h}+{px(r, 20)}+{px(r, 10)}")
        r.minsize(min(w, px(r, 480)), min(h, px(r, 420)))
        if canvas is not None:
            canvas.config(width=1, height=1)           # release: let it fill the window now

    # ------------------------------------------------------ thread -> UI
    def post(self, fn, *args) -> None:
        self._q.put((fn, args))

    def _pump(self) -> None:
        try:
            while True:
                fn, args = self._q.get_nowait()
                try:
                    fn(*args)
                except Exception as exc:  # never kill the pump
                    print("UI callback failed:", exc)
        except queue.Empty:
            pass
        self.root.after(60, self._pump)

    # --------------------------------------------------------------- log
    def build_log(self, parent, height: int = 12) -> ScrolledText:
        box = ScrolledText(parent, height=height, font=MONO_S, wrap="word", bg=CONSOLE_BG,
                           fg=INK, insertbackground=INK, relief="flat", borderwidth=0,
                           highlightthickness=1, highlightbackground=BORDER, highlightcolor=BORDER,
                           padx=px(self.root, 10), pady=px(self.root, 8))
        for level, color in LEVEL_COLORS.items():
            box.tag_configure(level, foreground=color)
        box.tag_configure("bad", foreground=LEVEL_COLORS["bad"], font=("Consolas", 9, "bold"))
        self.log_box = box
        return box

    def log(self, msg: str, level: str = "info") -> None:
        self.post(self._append_log, f"[{time.strftime('%H:%M:%S')}] {msg}\n", level)

    def _append_log(self, text: str, level: str) -> None:
        self.log_box.insert(tk.END, text, level)
        self.log_box.see(tk.END)

    # ------------------------------------------------------ shared dialogs
    def ask_from_thread(self, title: str, question: str, timeout: float = 80) -> bool:
        """Yes/No popup asked from a network thread; waits for the user's click.
        No answer within `timeout` seconds counts as No."""
        answer, done = [False], threading.Event()

        def ask():
            self.root.bell()
            answer[0] = messagebox.askyesno(title, question, icon="warning", parent=self.root)
            done.set()

        self.post(ask)
        done.wait(timeout)
        return answer[0]

    def start_failed(self, exc: Exception, folder) -> None:
        messagebox.showerror("Could not start", (
            f"{exc}\n\nIf a saved file is damaged, delete it from:\n{folder}\n"
            f"A new key is then created, so exchange keys again."))

    def toggle_recording(self, recorder, button, idle_text: str, on_wav, on_start=lambda: None):
        """One button that starts and stops the microphone; on_wav gets the WAV bytes."""
        if not recorder.recording:
            try:
                recorder.start()
            except Exception as exc:
                messagebox.showerror("Microphone", f"Could not start recording:\n{exc}")
                return
            button.config(text="■ Stop recording")
            on_start()
            return
        button.config(text=idle_text)
        try:
            wav = recorder.stop()
        except Exception as exc:
            messagebox.showerror("Microphone", str(exc))
            return
        on_wav(wav)

    # --------------------------------------------------- background work
    def background(self, fn, *args, done=None, busy=(), on_finally=None) -> None:
        for w in busy:
            w.config(state=tk.DISABLED)

        def worker():
            try:
                result = fn(*args)
            except Exception as exc:
                self.log(f"ERROR: {exc}", "bad")
                self.post(messagebox.showerror, "Error", str(exc))
            else:
                if done:
                    self.post(done, result)
            finally:
                for w in busy:
                    self.post(w.config, {"state": tk.NORMAL})
                if on_finally:
                    self.post(on_finally)        # always runs: good for hiding a progress bar

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------- progress bar
    def make_progress(self, parent):
        """A progress row (bar + caption), hidden until shown. Drive it with prog_begin /
        prog_step / prog_end - all post to the UI thread, so a worker can call them. Returns an
        opaque handle. Used for message send/receive and the MITM's AI-model load."""
        holder = ttk.Frame(parent, style="Card.TFrame")
        bar = ttk.Progressbar(holder, mode="determinate", maximum=100)
        bar.pack(fill="x")
        cap = ttk.Label(holder, text="", style="Helper.TLabel")
        cap.pack(anchor="w", pady=(px(self.root, 3), 0))
        return {"holder": holder, "bar": bar, "cap": cap, "shown": False}

    def prog_begin(self, h, total=None, text: str = "") -> None:
        """total=None -> an indeterminate 'working' bar (e.g. loading a model); a number ->
        a determinate bar counting up to it."""
        self.post(self._prog_begin, h, total, text)

    def _prog_begin(self, h, total, text=""):
        if not h["shown"]:
            h["holder"].pack(fill="x", pady=(px(self.root, 10), 0))
            h["shown"] = True
            self.relayout()
        if total is None:
            h["bar"].config(mode="determinate", maximum=100, value=0)
            h["bar"].config(mode="indeterminate")
            h["bar"].start(12)
        else:
            h["bar"].stop()
            h["bar"].config(mode="determinate", maximum=max(int(total), 1), value=0)
        h["cap"].config(text=text)

    def prog_step(self, h, done: int, total: int, text: str | None = None) -> None:
        self.post(self._prog_step, h, done, total, text)

    def _prog_step(self, h, done, total, text):
        if str(h["bar"].cget("mode")) == "determinate":
            h["bar"].config(maximum=max(int(total), 1), value=done)
        h["cap"].config(text=text if text is not None else f"{done} / {total} packets")

    def prog_end(self, h) -> None:
        self.post(self._prog_end, h)

    def _prog_end(self, h):
        try:
            h["bar"].stop()
        except Exception:
            pass
        if h["shown"]:
            h["holder"].pack_forget()
            h["shown"] = False
            self.relayout()


def show_histogram_window(root, title: str, series) -> None:
    """series: list of (label, data_bytes, colour). One bar chart per series."""
    win = tk.Toplevel(root, bg=BG)
    win.title(title)
    W, H = px(root, 720), px(root, 190)
    for label, data, color in series:
        hist = analysis.byte_histogram(data)
        tk.Label(win, bg=BG, fg=INK, font=MONO_S, anchor="w", justify="left", text=(
            f"{label}:  {len(data):,} bytes  |  entropy {analysis.shannon_entropy(data):.4f} "
            f"bits/byte (max 8)  |  chi-square {analysis.chi_square_uniform(data):,.0f} "
            f"(~255 = random)")).pack(anchor="w", padx=10, pady=(10, 0))
        c = tk.Canvas(win, width=W, height=H, bg=CONSOLE_BG, highlightthickness=1,
                      highlightbackground=BORDER)
        c.pack(padx=10, pady=4)
        mx = max(int(hist.max()), 1)
        bw = (W - 50) / 256
        for i, v in enumerate(hist):
            x0 = 40 + i * bw
            h = (H - 35) * v / mx
            c.create_rectangle(x0, H - 20 - h, x0 + bw, H - 20, fill=color, outline="")
        c.create_line(40, H - 20, W - 10, H - 20, fill=BORDER)
        for i, txt in ((0, "0x00"), (128, "0x80"), (255, "0xFF")):
            c.create_text(40 + i * bw, H - 8, text=txt, font=("Consolas", 8), fill=MUTED)
        c.create_text(20, 15, text=f"{mx:,}", font=("Consolas", 7), anchor="w", fill=MUTED)
    tk.Label(win, bg=BG, fg=MUTED, font=("Segoe UI", 9), wraplength=W, justify="left", text=(
        "A flat histogram means every byte value is equally likely: frequency / statistical "
        "analysis gives the attacker nothing to work with.")).pack(padx=10, pady=(0, 10))


def read_port(entry) -> int | None:
    """The port typed in `entry`, or None (after telling the user) if it is not 1-65535."""
    try:
        port = int(entry.get().strip())
        if 1 <= port <= 65535:
            return port
    except ValueError:
        pass
    messagebox.showerror("Port", f"'{entry.get()}' is not a valid port. Use a number such as 5001.")
    entry.focus_set()
    return None


def labeled_entry(parent, label: str, value, width: int, row: int, col: int, on_enter=None):
    ttk.Label(parent, text=label).grid(row=row, column=col, sticky="w", padx=(0, 8), pady=4)
    e = ttk.Entry(parent, width=width)
    e.insert(0, str(value))
    e.grid(row=row, column=col + 1, sticky="w", padx=(0, 16), pady=4)
    if on_enter:
        e.bind("<Return>", lambda _e: on_enter())
    return e
