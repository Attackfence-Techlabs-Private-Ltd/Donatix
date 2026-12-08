"""Donatix console: live DNS threat dashboard, capture control and PDF report generation.

Double-click to open (.pyw runs without a console). Standard library only (Tkinter).
"""
import ctypes
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

TASKS = ["DNSDataAnalytics", "TiAnalytics", "findBeaconingHosts", "DGAEvaluation", "findDnsTunnelingHosts", "TsharkQuery"]
HERE = os.path.dirname(os.path.abspath(__file__))
# The tasks write to the installed copy, so a copy run from elsewhere reports on that
SRC = os.path.join(HERE, "scripts", "src")
if not os.path.exists(os.path.join(SRC, "networkdata.db")):
    SRC = r"C:\Donatix\Windows\scripts\src"
DB = os.path.join(SRC, "networkdata.db")
# The repo copy first, so a checkout runs with its own shared code
sys.path[:0] = [os.path.join(HERE, "scripts", "src"), SRC]
from knownServices import known_service  # noqa: E402  flags on well-known services are likely false

BRAND_DIR = os.path.join(SRC, "brand")
if not os.path.isdir(BRAND_DIR):
    BRAND_DIR = os.path.join(HERE, "scripts", "src", "brand")
PERIODS = [("24 hours", 1), ("7 days", 7), ("30 days", 30), ("All data", 0), ("Custom", -1)]
REFRESH_MS = 5000

# AttackFence palette, same values as generateReport.py so the console matches the PDF
BG, PANEL, PANEL2 = "#160001", "#210a0c", "#2b1214"
RED, RED_DIM = "#e51f28", "#b71920"
INK, INK2, MUTED, RULE = "#ffffff", "#c0c0c0", "#8a7f80", "#3d2628"
AMBER, GREEN = "#f0a020", "#22a34a"
VERDICT = {"malicious": RED, "suspicious": AMBER, "benign": GREEN}

# Query packets carry no response code; on a query the client is the source, on a response the destination
CLIENT = "case when coalesce(rcode, '') = '' then src else dst end"


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)


def capture_state():
    out = run("schtasks", "/query", "/tn", "TsharkQuery", "/fo", "csv", "/nh")
    if out.returncode:
        return "NOT INSTALLED"
    return "STOPPED" if "Disabled" in out.stdout else "CAPTURING"


def snapshot():
    """Headline numbers and the latest lookups, read-only so capture writes are never blocked."""
    if not os.path.exists(DB):
        return None
    conn = sqlite3.connect("file:{}?mode=ro".format(DB.replace("\\", "/")), uri=True, timeout=1)
    try:
        q = lambda sql: conn.execute(sql).fetchall()

        def optional(sql):  # some tables only exist once their task has run
            try:
                return q(sql)[0][0] or 0
            except sqlite3.Error:
                return 0
        packets, last = q("select count(*), max(time) from dns_query_data")[0]
        data = {
            "packets": packets,
            "devices": q("select count(distinct {0}) from dns_query_data where {0} <> ''".format(CLIENT))[0][0],
            "domains": q("select count(distinct qname) from dns_query_data where qname <> ''")[0][0],
            "dga": optional("select count(*) from dgaHosts"),
            "tunnel": optional("select count(*) from dnsTunneling"),
            "beacon": optional("select count(distinct srcIp || destIp) from beaconingHosts"),
            "last": last,
            "feed": q("select time, {}, qname, coalesce(tiVerdict, '') from dns_query_data "
                      "where qname <> '' order by id desc limit 14".format(CLIENT)),
        }
        flagged = q("select qname, tiVerdict, count(*) from dns_query_data where tiVerdict in ('suspicious', 'malicious') "
                    "group by 1, 2 order by 3 desc")
        real = [row for row in flagged if not known_service(row[0])]
        data["flagged"] = len({row[0] for row in real})
        # Real hits first, malicious before suspicious; known services after them
        data["top"] = (sorted(real, key=lambda row: row[1] != "malicious") +
                       [row for row in flagged if known_service(row[0])])[:6]
        return data
    finally:
        conn.close()


def load_brand_fonts():
    # Process-private, so nothing is installed on the machine
    for w in ("400", "600", "700"):
        path = os.path.join(BRAND_DIR, "Inter-{}.ttf".format(w))
        if os.path.exists(path):
            ctypes.windll.gdi32.AddFontResourceExW(path, 0x10, 0)


class Console(tk.Tk):
    def __init__(self):
        super().__init__()
        from tkinter import font
        self.ff = "Inter" if "Inter" in font.families(self) else "Segoe UI"
        self.title("Donatix - DNS Threat Console")
        self.configure(bg=BG)
        self.minsize(1000, 640)
        self.busy = False
        self.blink = False
        self.capture = "..."

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Red.Horizontal.TProgressbar", troughcolor=PANEL2, background=RED, bordercolor=PANEL2,
                        lightcolor=RED, darkcolor=RED_DIM)

        self.build_header()
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(1, weight=1)
        self.build_tiles(body)
        self.build_feed(body)
        self.build_report(body)
        self.tick()
        self.pulse()

    # ---------- widgets
    def f(self, size, weight="normal"):
        return (self.ff, size, weight)

    def card(self, parent, title):
        frame = tk.Frame(parent, bg=PANEL, highlightthickness=1, highlightbackground=RULE)
        tk.Label(frame, text=title.upper(), bg=PANEL, fg=MUTED, font=self.f(8, "bold")).pack(anchor="w", padx=14, pady=(12, 4))
        return frame

    def button(self, parent, text, command, primary=False):
        bg, hover = (RED, RED_DIM) if primary else (PANEL2, RULE)
        b = tk.Button(parent, text=text, command=command, bg=bg, fg=INK, activebackground=hover, activeforeground=INK,
                      relief="flat", bd=0, cursor="hand2", font=self.f(10 if primary else 9, "bold"),
                      padx=16, pady=9 if primary else 6, disabledforeground=MUTED)
        b.bind("<Enter>", lambda _: b.config(bg=hover) if b["state"] == "normal" else None)
        b.bind("<Leave>", lambda _: b.config(bg=bg))
        return b

    def build_header(self):
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=18, pady=(16, 12))
        logo = os.path.join(BRAND_DIR, "af_wordmark.png")
        if os.path.exists(logo):
            self.logo = tk.PhotoImage(file=logo).subsample(3)
            tk.Label(head, image=self.logo, bg=BG).pack(side="left")
            tk.Frame(head, bg=RULE, width=1, height=28).pack(side="left", padx=14)
        titles = tk.Frame(head, bg=BG)
        titles.pack(side="left")
        tk.Label(titles, text="DONATIX", bg=BG, fg=INK, font=self.f(16, "bold")).pack(anchor="w")
        tk.Label(titles, text="DNS threat detection console", bg=BG, fg=MUTED, font=self.f(9)).pack(anchor="w")

        right = tk.Frame(head, bg=BG)
        right.pack(side="right")
        self.stop_btn = self.button(right, "■  Stop capture", lambda: self.toggle_capture(False))
        self.stop_btn.pack(side="right", padx=(8, 0))
        self.start_btn = self.button(right, "▶  Start capture", lambda: self.toggle_capture(True))
        self.start_btn.pack(side="right", padx=(8, 0))
        pill = tk.Frame(right, bg=PANEL, highlightthickness=1, highlightbackground=RULE)
        pill.pack(side="right", padx=(0, 6))
        self.dot = tk.Canvas(pill, width=12, height=12, bg=PANEL, highlightthickness=0)
        self.dot.pack(side="left", padx=(10, 6), pady=8)
        self.dot_id = self.dot.create_oval(2, 2, 11, 11, fill=MUTED, outline="")
        self.state_lbl = tk.Label(pill, text="CHECKING", bg=PANEL, fg=INK2, font=self.f(9, "bold"))
        self.state_lbl.pack(side="left", padx=(0, 12))

    def build_tiles(self, body):
        row = tk.Frame(body, bg=BG)
        row.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        self.tiles = {}
        for i, (key, label) in enumerate([("packets", "DNS packets"), ("devices", "Devices seen"),
                                          ("domains", "Unique domains"), ("flagged", "Threat-intel hits"),
                                          ("dga", "DGA hosts"), ("tunnel", "Tunneling suspects"),
                                          ("beacon", "Beaconing pairs")]):
            row.columnconfigure(i, weight=1, uniform="tile")
            tile = tk.Frame(row, bg=PANEL, highlightthickness=1, highlightbackground=RULE)
            tile.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            value = tk.Label(tile, text="-", bg=PANEL, fg=INK, font=self.f(20, "bold"))
            value.pack(anchor="w", padx=12, pady=(10, 0))
            tk.Label(tile, text=label, bg=PANEL, fg=MUTED, font=self.f(8)).pack(anchor="w", padx=12, pady=(0, 10))
            self.tiles[key] = (tile, value)

    def build_feed(self, body):
        left = tk.Frame(body, bg=BG)
        left.grid(row=1, column=0, sticky="nsew", padx=(0, 12))
        left.rowconfigure(0, weight=3)
        left.rowconfigure(1, weight=2)
        left.columnconfigure(0, weight=1)

        feed = self.card(left, "Live DNS activity")
        feed.grid(row=0, column=0, sticky="nsew", pady=(0, 12))
        self.feed_meta = tk.Label(feed, text="", bg=PANEL, fg=MUTED, font=self.f(8))
        self.feed_meta.place(relx=1.0, x=-14, y=12, anchor="ne")
        self.feed = tk.Text(feed, bg=PANEL, fg=INK2, bd=0, highlightthickness=0, font=("Consolas", 9),
                            height=14, wrap="none", cursor="arrow")
        self.feed.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        for verdict, color in VERDICT.items():
            self.feed.tag_config(verdict, foreground=color)
        self.feed.tag_config("dim", foreground=MUTED)

        top = self.card(left, "Flagged domains")
        top.grid(row=1, column=0, sticky="nsew")
        self.top = tk.Text(top, bg=PANEL, fg=INK2, bd=0, highlightthickness=0, font=("Consolas", 9),
                           height=6, wrap="none", cursor="arrow")
        self.top.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        for verdict, color in VERDICT.items():
            self.top.tag_config(verdict, foreground=color)
        self.top.tag_config("dim", foreground=MUTED)

    def build_report(self, body):
        rep = self.card(body, "Threat report")
        rep.grid(row=1, column=1, sticky="nsew")
        inner = tk.Frame(rep, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=14, pady=(4, 14))

        tk.Label(inner, text="Time window", bg=PANEL, fg=INK2, font=self.f(9, "bold")).pack(anchor="w")
        seg = tk.Frame(inner, bg=PANEL)
        seg.pack(fill="x", pady=(6, 4))
        self.period = tk.IntVar(value=0)
        for label, days in PERIODS:
            tk.Radiobutton(seg, text=label, value=days, variable=self.period, indicatoron=0, command=self.toggle_custom,
                           bg=PANEL2, fg=INK2, selectcolor=RED, activebackground=RULE, activeforeground=INK,
                           relief="flat", bd=0, font=self.f(8, "bold"), padx=8, pady=6, cursor="hand2",
                           offrelief="flat").pack(side="left", padx=(0, 4), fill="x", expand=True)
        self.custom = tk.Frame(inner, bg=PANEL)
        tk.Label(self.custom, text="Last", bg=PANEL, fg=INK2, font=self.f(9)).pack(side="left")
        self.days = tk.Spinbox(self.custom, from_=1, to=3650, width=5, bg=PANEL2, fg=INK, buttonbackground=PANEL2,
                               insertbackground=INK, relief="flat", font=self.f(9))
        self.days.delete(0, "end")
        self.days.insert(0, "3")
        self.days.pack(side="left", padx=6)
        tk.Label(self.custom, text="days", bg=PANEL, fg=INK2, font=self.f(9)).pack(side="left")
        self.custom_anchor = tk.Frame(inner, bg=PANEL, height=1)
        self.custom_anchor.pack(fill="x")

        tk.Label(inner, text="Save to", bg=PANEL, fg=INK2, font=self.f(9, "bold")).pack(anchor="w", pady=(12, 4))
        path_row = tk.Frame(inner, bg=PANEL)
        path_row.pack(fill="x")
        self.folder = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "Downloads"))
        tk.Entry(path_row, textvariable=self.folder, bg=PANEL2, fg=INK, insertbackground=INK, relief="flat",
                 font=self.f(9)).pack(side="left", fill="x", expand=True, ipady=5)
        self.button(path_row, "Browse", self.browse).pack(side="left", padx=(6, 0))

        tk.Label(inner, text="Options", bg=PANEL, fg=INK2, font=self.f(9, "bold")).pack(anchor="w", pady=(12, 2))
        self.refresh_ti = tk.BooleanVar(value=True)
        self.stop_first = tk.BooleanVar(value=False)
        self.open_after = tk.BooleanVar(value=True)
        for text, var in [("Re-check latest lookups against threat intel", self.refresh_ti),
                          ("Stop capture before generating", self.stop_first),
                          ("Open the PDF when it is ready", self.open_after)]:
            tk.Checkbutton(inner, text=text, variable=var, bg=PANEL, fg=INK2, selectcolor=PANEL2, activebackground=PANEL,
                           activeforeground=INK, font=self.f(9), bd=0, highlightthickness=0,
                           cursor="hand2").pack(anchor="w", pady=1)

        self.gen_btn = self.button(inner, "Generate threat report", self.generate, primary=True)
        self.gen_btn.pack(fill="x", pady=(16, 8))
        self.progress = ttk.Progressbar(inner, mode="indeterminate", style="Red.Horizontal.TProgressbar")
        self.status = tk.Label(inner, text="Ready", bg=PANEL, fg=MUTED, font=self.f(8), anchor="w", justify="left",
                               wraplength=330)
        self.status.pack(fill="x", pady=(6, 0))
        self.open_btn = self.button(inner, "Open last report", lambda: os.startfile(self.last_report))
        self.last_report = None

    # ---------- live refresh
    def tick(self):
        def work():
            try:
                data = snapshot()
            except sqlite3.Error:
                data = None
            state = capture_state()
            self.after(0, self.render, data, state)
        threading.Thread(target=work, daemon=True).start()
        self.after(REFRESH_MS, self.tick)

    def render(self, data, state):
        self.capture = state
        self.state_lbl.config(text=state, fg={"CAPTURING": INK, "STOPPED": AMBER}.get(state, RED))
        if not self.busy:
            self.start_btn.config(state="disabled" if state == "CAPTURING" else "normal")
            self.stop_btn.config(state="disabled" if state != "CAPTURING" else "normal")
        if not data:
            self.feed_meta.config(text="no capture database yet")
            return
        alert = {"flagged": data["flagged"], "dga": data["dga"], "tunnel": data["tunnel"], "beacon": data["beacon"]}
        for key, (tile, value) in self.tiles.items():
            value.config(text="{:,}".format(data[key]), fg=RED if alert.get(key) else INK)
            tile.config(highlightbackground=RED_DIM if alert.get(key) else RULE)
        self.feed_meta.config(text="last packet {}".format((data["last"] or "-")[:19]))

        self.feed.config(state="normal")
        self.feed.delete("1.0", "end")
        for time, client, qname, verdict in data["feed"]:
            self.feed.insert("end", "{}  ".format(time[11:19]), "dim")
            self.feed.insert("end", "{:<25} ".format((client or "-")[:25]))
            if verdict in ("suspicious", "malicious") and known_service(qname):
                verdict = "known"
            self.feed.insert("end", "{:<36} ".format(qname[:36]), verdict if verdict in VERDICT else "")
            label = "KNOWN SERVICE" if verdict == "known" else verdict.upper() if verdict in VERDICT else ""
            self.feed.insert("end", label + "\n", "dim" if verdict == "known" else verdict)
        self.feed.config(state="disabled")

        self.top.config(state="normal")
        self.top.delete("1.0", "end")
        if not data["top"]:
            self.top.insert("end", "No threat-intel hits so far.", "dim")
        for qname, verdict, hits in data["top"]:
            service = known_service(qname)
            tag = "dim" if service else verdict
            self.top.insert("end", "● ", tag)
            self.top.insert("end", "{:<11}".format(verdict.upper()), tag)
            self.top.insert("end", "{:<32} ".format(qname[:32]), tag if service else "")
            self.top.insert("end", "{:>4} hits".format(hits), "dim")
            self.top.insert("end", "   false alarm? {}\n".format(service) if service else "\n", "dim")
        self.top.config(state="disabled")

    def pulse(self):
        self.blink = not self.blink
        color = (RED if self.blink else RED_DIM) if self.capture == "CAPTURING" else MUTED
        self.dot.itemconfig(self.dot_id, fill=color)
        self.after(700, self.pulse)

    # ---------- actions
    def toggle_custom(self):
        if self.period.get() == -1:
            self.custom.pack(anchor="w", pady=(4, 0), before=self.custom_anchor)
        else:
            self.custom.pack_forget()

    def browse(self):
        folder = filedialog.askdirectory(initialdir=self.folder.get())
        if folder:
            self.folder.set(folder)

    def toggle_capture(self, on):
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="disabled")
        self.state_lbl.config(text="STARTING" if on else "STOPPING", fg=INK2)
        threading.Thread(target=lambda: (set_capture(on), self.after(0, self.tick_once)), daemon=True).start()

    def tick_once(self):
        threading.Thread(target=lambda: self.after(0, self.render, snapshot(), capture_state()), daemon=True).start()

    def say(self, text, color=MUTED):
        self.status.config(text=text, fg=color)

    def generate(self):
        days = self.period.get()
        if days == -1:
            try:
                days = int(self.days.get())
            except ValueError:
                days = 0
            if days < 1:
                return messagebox.showerror("Donatix", "Enter a whole number of days greater than 0.")
        folder = self.folder.get()
        if not os.path.isdir(folder):
            return messagebox.showerror("Donatix", "Folder does not exist:\n" + folder)
        output = os.path.join(folder, "Donatix_Report_{:%Y-%m-%d_%H%M}.pdf".format(datetime.now()))
        self.busy = True
        self.gen_btn.config(state="disabled", text="Generating...")
        self.progress.pack(fill="x", before=self.status)
        self.progress.start(12)
        threading.Thread(target=self.build, args=(days, output), daemon=True).start()

    def build(self, days, output):
        # Runs off the UI thread; only touches widgets through self.after
        # The PATH python, like install.bat and the tasks: pyw.exe may have opened the panel with another one
        # but never the Microsoft Store stub, which a stale PATH can still point at
        py = shutil.which("python")
        if not py or "WindowsApps" in py:
            py = sys.executable
        if self.stop_first.get():
            self.after(0, self.say, "Step 1/3  Stopping capture...")
            set_capture(False)
        if self.refresh_ti.get():
            self.after(0, self.say, "Step 2/3  Checking latest lookups against threat intel...")
            run(py, os.path.join(SRC, "analyticsTIReq.py"))
        self.after(0, self.say, "Step 3/3  Building the PDF, this can take a minute...")
        cmd = [py, os.path.join(SRC, "generateReport.py"), "-o", output] + (["--days", str(days)] if days else [])
        self.after(0, self.done, run(*cmd), output)

    def done(self, result, output):
        self.busy = False
        self.progress.stop()
        self.progress.pack_forget()
        self.gen_btn.config(state="normal", text="Generate threat report")
        if result.returncode:
            self.say("Report failed. See the error message.", RED)
            messagebox.showerror("Donatix", (result.stderr or result.stdout).strip()[-1500:] or "Report could not be generated.")
            return
        self.last_report = output
        self.say("Saved  " + output, GREEN)
        self.open_btn.pack(fill="x", pady=(8, 0))
        if self.open_after.get():
            os.startfile(output)


def set_capture(on):
    # Disabled as well as ended, or the 5 minute triggers would start them again
    for t in TASKS:
        run("schtasks", "/change", "/tn", t, "/enable" if on else "/disable")
        if not on:
            run("schtasks", "/end", "/tn", t)
    if on:  # capture starts now instead of at the next 5 minute trigger
        run("schtasks", "/run", "/tn", "TsharkQuery")


if __name__ == "__main__":
    # schtasks /change needs administrator rights
    if not ctypes.windll.shell32.IsUserAnAdmin():
        args = " ".join(['"{}"'.format(os.path.abspath(__file__))] + sys.argv[1:])
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, None, 1)
        sys.exit()
    if "--start" in sys.argv:  # the installer's "Start capturing now" option
        set_capture(True)
    ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on high-DPI laptops
    load_brand_fonts()
    Console().mainloop()
