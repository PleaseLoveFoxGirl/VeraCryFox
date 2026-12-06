"""VeraCryFox demo front end (Tkinter).

Run from this directory:
    python security/lifox/build.py
    python demo_gui.py

Three pages: secure wipe, deniable hidden volume, native self-test.
"""
from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from cipherext import hidden, lifox, wipe

BG, PANEL, TEXT, MUTED = "#101820", "#18242e", "#edf5f3", "#a8b9bc"


def human(value) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)


class Page(ttk.Frame):
    def __init__(self, notebook):
        super().__init__(notebook, padding=22)
        self.output = tk.Text(self, height=14, wrap="word", bg="#0d151b",
                              fg=TEXT, relief="flat", padx=12, pady=12)
        self.output.pack(fill="both", expand=True, pady=10)

    def row(self, parent, number, label, variable, secret=False):
        ttk.Label(parent, text=label).grid(row=number, column=0, sticky="w", pady=6, padx=(0, 10))
        ttk.Entry(parent, textvariable=variable, show="•" if secret else "", width=64).grid(
            row=number, column=1, sticky="ew", pady=6)

    def pick(self, variable, save=False):
        value = (filedialog.asksaveasfilename(parent=self) if save
                 else filedialog.askopenfilename(parent=self))
        if value:
            variable.set(value)

    def show(self, value):
        self.output.delete("1.0", "end")
        self.output.insert("1.0", value if isinstance(value, str) else human(value))


class WipePage(Page):
    def __init__(self, notebook):
        super().__init__(notebook)
        self.target = tk.StringVar()
        self.passes = tk.StringVar(value="3")
        ttk.Label(self, text="随机数填充擦除", font=("Microsoft YaHei UI", 15, "bold")).pack(anchor="w")
        ttk.Label(self, text="多遍 OS 随机数覆写 · 每块写入前 PFR 校验 · 完成后截断",
                  foreground=MUTED).pack(anchor="w", pady=(0, 10))
        form = ttk.Frame(self)
        form.pack(fill="x")
        self.row(form, 0, "目标文件", self.target)
        self.row(form, 1, "遍数（1–32）", self.passes)
        ttk.Button(form, text="浏览…", command=lambda: self.pick(self.target)).grid(row=0, column=2, padx=8)
        ttk.Button(self, text="开始擦除", command=self.run).pack(anchor="w", pady=8)

    def run(self):
        try:
            passes = int(self.passes.get())
            report = wipe.secure_wipe(self.target.get().strip(), passes)
            self.show(report)
        except Exception as exc:  # noqa: BLE001 - user facing error
            messagebox.showerror("擦除失败", str(exc), parent=self)


class HiddenPage(Page):
    def __init__(self, notebook):
        super().__init__(notebook)
        self.carrier = tk.StringVar()
        self.size_mb = tk.StringVar(value="64")
        self.payload = tk.StringVar()
        self.outer = tk.StringVar()
        self.real = tk.StringVar()
        ttk.Label(self, text="可否认隐藏卷", font=("Microsoft YaHei UI", 15, "bold")).pack(anchor="w")
        ttk.Label(self, text="载体无结构；隐藏偏移由密码派生；双密码分别打开隐藏/外层内容",
                  foreground=MUTED).pack(anchor="w", pady=(0, 10))
        form = ttk.Frame(self)
        form.pack(fill="x")
        self.row(form, 0, "载体文件", self.carrier)
        self.row(form, 1, "大小（MiB，≥4）", self.size_mb)
        self.row(form, 2, "隐藏内容文件", self.payload)
        self.row(form, 3, "外层密码", self.outer, secret=True)
        self.row(form, 4, "隐藏密码", self.real, secret=True)
        actions = ttk.Frame(self)
        actions.pack(anchor="w", pady=8)
        ttk.Button(actions, text="创建", command=self.create).pack(side="left")
        ttk.Button(actions, text="打开隐藏", command=self.open_hidden).pack(side="left", padx=8)
        ttk.Button(actions, text="打开外层", command=self.open_outer).pack(side="left")

    def create(self):
        try:
            payload = Path(self.payload.get().strip()).read_bytes()
            report = hidden.create_hidden_volume(
                self.carrier.get().strip(), int(self.size_mb.get()) << 20,
                self.outer.get().encode(), self.real.get().encode(), payload)
            self.show(report)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("创建失败", str(exc), parent=self)

    def open_hidden(self):
        try:
            data = hidden.open_hidden_volume(self.carrier.get().strip(),
                                             self.real.get().encode())
            out = filedialog.asksaveasfilename(parent=self)
            if out:
                Path(out).write_bytes(data)
                self.show({"written": out, "bytes": len(data)})
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("打开失败", str(exc), parent=self)

    def open_outer(self):
        try:
            data = hidden.open_outer_volume(self.carrier.get().strip(),
                                            self.outer.get().encode())
            out = filedialog.asksaveasfilename(parent=self)
            if out:
                Path(out).write_bytes(data)
                self.show({"written": out, "bytes": len(data)})
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("打开失败", str(exc), parent=self)


class SelfTestPage(Page):
    def __init__(self, notebook):
        super().__init__(notebook)
        ttk.Label(self, text="Lifox 原生内核自检", font=("Microsoft YaHei UI", 15, "bold")).pack(anchor="w")
        ttk.Label(self, text=("已加载 " + lifox.version()) if lifox.available()
                  else ("未加载：" + lifox.load_error()), foreground=MUTED).pack(anchor="w", pady=(0, 10))
        ttk.Button(self, text="运行完整自检", command=self.run).pack(anchor="w", pady=8)

    def run(self):
        data = bytes(range(256)) * 64
        damaged = bytearray(data)
        damaged[10000] ^= 0x5A
        summary = lifox.integrity_digest(data)
        self.show({
            "selftest": "pass" if lifox.selftest() == 0 else "fail",
            "pfr_random": "pass" if lifox.pfr_health(bytes(range(256)) * 16) else "fail",
            "pfr_structured": "rejected" if not lifox.pfr_health(bytes(4096)) else "fail",
            "integrity": "intact" if lifox.integrity_verify(data, summary)[0] else "fail",
            "damage_offset": lifox.integrity_verify(bytes(damaged), summary)[1],
        })


def main() -> None:
    root = tk.Tk()
    root.title("VeraCryFox · Lifox 内核演示")
    root.geometry("960x720")
    root.configure(bg=BG)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background=BG)
    style.configure("TLabel", background=BG, foreground=TEXT)
    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=18, pady=18)
    notebook.add(WipePage(notebook), text="  安全擦除  ")
    notebook.add(HiddenPage(notebook), text="  隐藏卷  ")
    notebook.add(SelfTestPage(notebook), text="  内核自检  ")
    root.mainloop()


if __name__ == "__main__":
    main()
