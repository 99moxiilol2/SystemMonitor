Virustotal says its a virus but its a false positive the source code is down below

"""SystemMonitor: CPU, RAM, GPU, network and processes. Windows 10/11.

Setup:  pip install psutil
Run:    double-click system_monitor.pyw (no console window)
"""
import collections
import ctypes
import re
import threading
import time
import tkinter as tk
from ctypes import wintypes
from tkinter import messagebox, ttk

import psutil

BG, PANEL, TEXT, MUTED, GRID = "#10161d", "#1a232e", "#eef3f7", "#93a4b5", "#314152"
CPU, RAM, GPU, DOWN, UP = "#5bb8f5", "#b99cf2", "#73d49b", "#f2c45a", "#f58a78"
INTERVAL, HISTORY = 1.0, 60


class _Value(ctypes.Structure):
    _fields_ = [("status", wintypes.DWORD), ("value", ctypes.c_double)]


class _Item(ctypes.Structure):
    _fields_ = [("name", wintypes.LPWSTR), ("data", _Value)]


class GpuCounters:
    """Windows performance counters: works for NVIDIA, AMD and Intel,
    and on non-English Windows."""

    def __init__(self):
        self.pdh = ctypes.WinDLL("pdh")
        handle, dword = ctypes.c_void_p, wintypes.DWORD
        signatures = {
            "PdhOpenQueryW": [wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(handle)],
            "PdhAddEnglishCounterW": [handle, wintypes.LPCWSTR, ctypes.c_size_t,
                                      ctypes.POINTER(handle)],
            "PdhCollectQueryData": [handle],
            "PdhGetFormattedCounterArrayW": [handle, dword, ctypes.POINTER(dword),
                                             ctypes.POINTER(dword), ctypes.c_void_p],
        }
        for name, args in signatures.items():
            function = getattr(self.pdh, name)
            function.argtypes, function.restype = args, dword
        self.query = handle()
        self.pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.query))
        self.engine = self._add(r"\GPU Engine(*)\Utilization Percentage")
        self.memory = self._add(r"\GPU Adapter Memory(*)\Dedicated Usage")
        self.pdh.PdhCollectQueryData(self.query)

    def _add(self, path):
        counter = ctypes.c_void_p()
        self.pdh.PdhAddEnglishCounterW(self.query, path, 0, ctypes.byref(counter))
        return counter

    def _read(self, counter):
        size, count = wintypes.DWORD(0), wintypes.DWORD(0)
        args = (counter, 0x200, ctypes.byref(size), ctypes.byref(count))
        if self.pdh.PdhGetFormattedCounterArrayW(*args, None) != 0x800007D2:  # MORE_DATA
            return []
        buffer = ctypes.create_string_buffer(size.value)
        if self.pdh.PdhGetFormattedCounterArrayW(*args, buffer) != 0:
            return []
        items = ctypes.cast(buffer, ctypes.POINTER(_Item))
        return [(items[i].name, items[i].data.value)
                for i in range(count.value) if items[i].data.status in (0, 1)]

    def sample(self):
        """Return (total %, dedicated bytes, {pid: %})."""
        self.pdh.PdhCollectQueryData(self.query)
        engines, per_process = collections.Counter(), collections.Counter()
        for name, value in self._read(self.engine):
            match = re.match(r"pid_(\d+)_(.+)", name)
            if match:
                pid, engine = int(match[1]), match[2]
                engines[engine] += value
                per_process[pid] = max(per_process[pid], value)
        # Like Task Manager: the busiest engine is the GPU's load.
        total = min(max(engines.values(), default=0.0), 100.0)
        used = sum(value for _, value in self._read(self.memory))
        return total, used, per_process


class Sampler(threading.Thread):
    """Collects data off the UI thread. The slow process scan runs half as often."""

    def __init__(self):
        super().__init__(daemon=True)
        self.latest = None
        try:
            self.gpu = GpuCounters()
        except (OSError, AttributeError):
            self.gpu = None

    def run(self):
        cores = psutil.cpu_count() or 1
        psutil.cpu_percent()
        last_net, last_time = psutil.net_io_counters(pernic=True), time.monotonic()
        names, processes, tick = {}, [], 0
        while True:
            time.sleep(INTERVAL)
            gpu, vram, gpu_by_pid = self.gpu.sample() if self.gpu else (None, 0, {})
            net, now = psutil.net_io_counters(pernic=True), time.monotonic()
            down = up = 0
            for name, stats in net.items():
                if name in last_net and not name.lower().startswith("loopback"):
                    down += max(stats.bytes_recv - last_net[name].bytes_recv, 0)
                    up += max(stats.bytes_sent - last_net[name].bytes_sent, 0)
            elapsed, last_net, last_time = now - last_time, net, now

            if tick % 2 == 0:
                processes, seen = [], {}
                for proc in psutil.process_iter():
                    if proc.pid == 0:  # System Idle Process
                        continue
                    try:
                        cached = names.get(proc)
                        name = cached or proc.name()
                        with proc.oneshot():
                            cpu = proc.cpu_percent() / cores
                            mem = proc.memory_info().rss
                    except psutil.AccessDenied:
                        name, cpu, mem = cached or f"PID {proc.pid}", 0.0, 0
                    except psutil.Error:
                        continue
                    seen[proc] = name
                    processes.append((proc, name, cpu, mem, gpu_by_pid.get(proc.pid, 0.0)))
                names = seen
            tick += 1

            self.latest = {
                "cpu": psutil.cpu_percent(), "ram": psutil.virtual_memory(),
                "gpu": gpu, "vram": vram, "down": down / elapsed,
                "up": up / elapsed, "processes": processes,
            }


def size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024


def blend(color, base=PANEL, amount=0.22):
    pairs = [(int(color[i:i + 2], 16), int(base[i:i + 2], 16)) for i in (1, 3, 5)]
    return "#" + "".join(f"{int(a * amount + b * (1 - amount)):02x}" for a, b in pairs)


class Graph(tk.Frame):
    def __init__(self, master, title, colors, scale, maximum=100):
        super().__init__(master, bg=PANEL, highlightthickness=2,
                         highlightbackground=PANEL, highlightcolor=PANEL)
        self.accent, self.maximum = colors[0], maximum
        body = tk.Frame(self, bg=PANEL, padx=14, pady=12)
        body.pack(fill="both", expand=True)
        tk.Label(body, text=title, bg=PANEL, fg=colors[0],
                 font=("Segoe UI Semibold", 10)).pack(anchor="w")
        self.value = tk.Label(body, text="...", bg=PANEL, fg=TEXT,
                              font=("Segoe UI Light", 24))
        self.value.pack(anchor="w")
        self.detail = tk.Label(body, bg=PANEL, fg=MUTED, font=("Segoe UI", 9))
        self.detail.pack(anchor="w")
        self.canvas = tk.Canvas(body, width=int(160 * scale), height=int(60 * scale),
                                bg=PANEL, highlightthickness=0)
        self.canvas.pack(fill="both", expand=True, pady=(8, 0))
        self.data = [collections.deque([0] * HISTORY, HISTORY) for _ in colors]
        # Create the shapes once and only move them later: much cheaper
        self.area = self.canvas.create_polygon(0, 0, 0, 0, 0, 0, fill=blend(colors[0]))
        self.lines = [self.canvas.create_line(0, 0, 0, 0, fill=c, width=2) for c in colors]
        self.canvas.bind("<Configure>", lambda _: self.draw())

    def push(self, values, text, detail):
        self.value.config(text=text)
        self.detail.config(text=detail)
        for series, value in zip(self.data, values):
            series.append(value)
        self.draw()

    def draw(self):
        w, h = self.canvas.winfo_width() - 2, self.canvas.winfo_height() - 3
        if w < 2 or h < 2:
            return
        top = self.maximum or max(max(map(max, self.data)) * 1.1, 10240)
        for i, (series, line) in enumerate(zip(self.data, self.lines)):
            points = []
            for x, v in enumerate(series):
                points += (x * w / (HISTORY - 1), 1 + h - min(v / top, 1) * h)
            self.canvas.coords(line, *points)
            if i == 0:
                self.canvas.coords(self.area, 0, h + 2, *points, w, h + 2)

    def select(self, on):
        color = self.accent if on else PANEL
        self.config(highlightbackground=color, highlightcolor=color)


class App:
    COLUMNS = {"name": ("Process", 300), "pid": ("PID", 80), "cpu": ("CPU %", 90),
               "mem": ("Memory", 110), "gpu": ("GPU %", 90)}

    def __init__(self, root):
        self.root, self.sampler = root, Sampler()
        self.shown, self.procs, self.rows = None, {}, {}
        self.sort, self.reverse = None, False  # None = normal order (by name)
        self.pending = None
        scale = root.winfo_fpixels("1i") / 96
        root.title("SystemMonitor")
        root.configure(bg=BG, padx=16, pady=12)
        root.geometry(f"{int(960 * scale)}x{int(700 * scale)}")
        root.minsize(int(760 * scale), int(520 * scale))

        header = tk.Frame(root, bg=BG)
        header.pack(fill="x", pady=(0, 10))
        tk.Label(header, text="SystemMonitor", bg=BG, fg=TEXT,
                 font=("Segoe UI Semibold", 16)).pack(side="left")
        self.status = tk.Label(header, bg=BG, fg=MUTED, font=("Segoe UI", 10))
        self.status.pack(side="right")

        cards = tk.Frame(root, bg=BG)
        cards.pack(fill="x")
        self.cpu = Graph(cards, "CPU", [CPU], scale)
        self.ram = Graph(cards, "Memory", [RAM], scale)
        self.gpu = Graph(cards, "GPU", [GPU], scale)
        self.net = Graph(cards, "Network", [DOWN, UP], scale, None)
        for i, graph in enumerate((self.cpu, self.ram, self.gpu, self.net)):
            graph.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            cards.columnconfigure(i, weight=1, uniform="card")
        self.cards = {"cpu": self.cpu, "mem": self.ram, "gpu": self.gpu}
        for key, graph in self.cards.items():
            self.clickable(graph, key)

        bar = tk.Frame(root, bg=BG, pady=12)
        bar.pack(fill="x")
        tk.Label(bar, text="Search", bg=BG, fg=MUTED,
                 font=("Segoe UI", 10)).pack(side="left")
        self.filter = tk.StringVar()
        self.filter.trace_add("write", lambda *_: self.search_soon())
        tk.Entry(bar, textvariable=self.filter, width=30, bg=PANEL, fg=TEXT,
                 insertbackground=TEXT, relief="flat", font=("Segoe UI", 10),
                 highlightthickness=1, highlightbackground=GRID,
                 highlightcolor=CPU).pack(side="left", padx=10, ipady=4)
        tk.Button(bar, text="End task", command=self.end_task, bg=PANEL, fg=UP,
                  activebackground=UP, activeforeground=BG, relief="flat", bd=0,
                  padx=16, pady=4, cursor="hand2",
                  font=("Segoe UI Semibold", 10)).pack(side="right")

        style = ttk.Style()
        style.theme_use("clam")
        style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=int(28 * scale), borderwidth=0,
                        font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background=BG, foreground=MUTED,
                        relief="flat", padding=8, font=("Segoe UI Semibold", 10))
        style.map("Treeview.Heading", background=[("active", GRID)])
        style.map("Treeview", background=[("selected", "#35688f")],
                  foreground=[("selected", "#ffffff")])
        style.configure("Vertical.TScrollbar", background=GRID, troughcolor=BG,
                        bordercolor=BG, lightcolor=GRID, darkcolor=GRID, arrowcolor=MUTED)
        style.map("Vertical.TScrollbar", background=[("active", MUTED)])

        table = tk.Frame(root, bg=BG)
        table.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(table, columns=list(self.COLUMNS),
                                 show="headings", selectmode="browse")
        for key, (title, width) in self.COLUMNS.items():
            anchor = "w" if key == "name" else "e"
            self.tree.heading(key, text=title, anchor=anchor,
                              command=lambda k=key: self.sort_by(k))
            self.tree.column(key, width=int(width * scale), anchor=anchor)
        self.tree.tag_configure("odd", background=blend("#ffffff", PANEL, 0.035))
        scroll = ttk.Scrollbar(table, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Delete>", lambda _: self.end_task())

        self.sampler.start()
        self.refresh()

    def clickable(self, widget, key):
        widget.config(cursor="hand2")
        widget.bind("<Button-1>", lambda _: self.sort_by(key), add="+")
        for child in widget.winfo_children():
            self.clickable(child, key)

    def refresh(self):
        data = self.sampler.latest
        if data is not None and data is not self.shown:
            new_processes = (self.shown is None
                             or data["processes"] is not self.shown["processes"])
            self.shown = data
            ram = data["ram"]
            self.cpu.push([data["cpu"]], f"{data['cpu']:.0f}%",
                          f"{psutil.cpu_count()} logical processors")
            self.ram.push([ram.percent], f"{ram.percent:.0f}%",
                          f"{size(ram.total - ram.available)} of {size(ram.total)}")
            if data["gpu"] is None:
                self.gpu.push([0], "N/A", "GPU counters unavailable")
            else:
                self.gpu.push([data["gpu"]], f"{data['gpu']:.0f}%",
                              f"{size(data['vram'])} dedicated memory")
            self.net.push([data["down"], data["up"]], f"{size(data['down'])}/s",
                          f"Download. Upload (red): {size(data['up'])}/s")
            hours, minutes = divmod(int(time.time() - psutil.boot_time()) // 60, 60)
            self.status.config(text=f"{len(data['processes'])} processes, "
                                    f"up {hours} h {minutes} min")
            if new_processes:
                self.fill_table()
        self.root.after(200, self.refresh)

    def search_soon(self):
        """Wait until typing pauses before rebuilding the list."""
        if self.pending:
            self.root.after_cancel(self.pending)
        self.pending = self.root.after(150, self.fill_table)

    def sort_by(self, key):
        """Click 1: biggest first. Click 2: smallest first. Click 3: normal."""
        if key != self.sort:
            self.sort, self.reverse = key, True
        elif self.reverse:
            self.reverse = False
        else:
            self.sort = None
        for column, (title, _) in self.COLUMNS.items():
            arrow = (" ▼" if self.reverse else " ▲") if column == self.sort else ""
            self.tree.heading(column, text=title + arrow)
        for column, card in self.cards.items():
            card.select(column == self.sort)
        self.fill_table()
        self.tree.yview_moveto(0)

    def fill_table(self):
        """Only touch what changed: redrawing every row is what causes lag."""
        if self.shown is None:
            return
        needle = self.filter.get().strip().lower()
        index = list(self.COLUMNS).index(self.sort or "name")
        found = [(name, p.pid, cpu, mem, gpu, p)
                 for p, name, cpu, mem, gpu in self.shown["processes"]
                 if needle in name.lower() or needle in str(p.pid)]
        found.sort(key=lambda r: r[index].lower() if index == 0 else r[index],
                   reverse=self.reverse)
        self.procs = {str(r[1]): (r[5], r[0]) for r in found}

        stale = [i for i in self.rows if i not in self.procs]
        if stale:
            self.tree.delete(*stale)
            for iid in stale:
                del self.rows[iid]
        order = []
        for position, (name, pid, cpu, mem, gpu, _) in enumerate(found):
            iid = str(pid)
            order.append(iid)
            row = ((name, pid, f"{cpu:.1f}", size(mem), f"{gpu:.1f}"),
                   ("odd",) if position % 2 else ())
            if iid not in self.rows:
                self.tree.insert("", "end", iid=iid, values=row[0], tags=row[1])
            elif self.rows[iid] != row:
                self.tree.item(iid, values=row[0], tags=row[1])
            self.rows[iid] = row
        if tuple(order) != self.tree.get_children():
            self.tree.set_children("", *order)

    def end_task(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("End task", "Select a process first.")
            return
        proc, name = self.procs[selected[0]]
        if not messagebox.askyesno(
                "End task", f"End {name} (PID {proc.pid})?\nUnsaved work will be lost."):
            return
        try:
            proc.terminate()  # psutil refuses if the PID has been reused
        except psutil.NoSuchProcess:
            pass
        except psutil.AccessDenied:
            messagebox.showerror(
                "End task", "Access denied. Run as administrator to end this process.")


def dark_title_bar(window):
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        on = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd), 20, ctypes.byref(on), ctypes.sizeof(on))
    except (AttributeError, OSError):
        pass


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled screens
    except (AttributeError, OSError):
        pass
    window = tk.Tk()
    App(window)
    dark_title_bar(window)
    window.mainloop()
