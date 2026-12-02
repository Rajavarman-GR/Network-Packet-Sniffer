"""Capture the real Tk window with synthetic packets on Windows for visual review.

Uses PrintWindow for the application's handle only; never copies the desktop.
Run with a working Windows display and trusted local Scapy installation.
"""

import argparse
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import time
import tkinter as tk

import scapy.all as scapy

from gui.main_window import PacketSnifferApp


def capture_window(root, output):
    root.update()
    hwnd = ctypes.windll.user32.GetAncestor(root.winfo_id(), 2)
    rect = wintypes.RECT()
    if not ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(rect)):
        raise RuntimeError("Could not read the app window bounds")
    width, height = rect.right - rect.left, rect.bottom - rect.top
    escaped_output = str(output).replace("'", "''")
    definition = ('using System; using System.Runtime.InteropServices; public class WinCap {'
                  '[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags); }')
    script = ("$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Drawing; "
              f"Add-Type -TypeDefinition '{definition}'; "
              f"$bmp=New-Object System.Drawing.Bitmap({width},{height}); "
              "$g=[System.Drawing.Graphics]::FromImage($bmp); $hdc=$g.GetHdc(); "
              f"$ok=[WinCap]::PrintWindow([IntPtr]{hwnd},$hdc,2); "
              "$g.ReleaseHdc($hdc); if(-not $ok){throw 'PrintWindow failed'}; "
              f"$bmp.Save('{escaped_output}',[System.Drawing.Imaging.ImageFormat]::Png); "
              "$g.Dispose(); $bmp.Dispose()")
    worker = subprocess.Popen(["powershell", "-NoProfile", "-Command", script],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 15
    while worker.poll() is None and time.monotonic() < deadline:
        root.update()
        time.sleep(.02)
    if worker.poll() is None:
        worker.kill()
    _, stderr = worker.communicate(timeout=2)
    if worker.returncode:
        output.unlink(missing_ok=True)
        raise RuntimeError("App-only capture failed: " + stderr[-300:])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", choices=("dashboard", "packets", "ai", "flows", "investigation", "statistics"),
                        default="dashboard")
    parser.add_argument("--theme", choices=("dark", "light"), default="dark")
    parser.add_argument("--size", choices=("normal", "minimum"), default="normal")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    root = tk.Tk()
    app = PacketSnifferApp(root)
    try:
        if args.size == "minimum":
            root.geometry("1000x600+20+30")
        if args.theme == "light":
            app._apply_settings({**app.config, "theme": "light"})
        for index in range(12):
            packet = scapy.IP(src=f"192.0.2.{index % 4 + 1}", dst="198.51.100.1") / scapy.UDP(
                sport=1000 + index, dport=53) / scapy.DNS(rd=1, qd=scapy.DNSQR(qname="example.org"))
            packet.time = 100 + index
            app._process_packet(packet)
        views = {"dashboard": app.overview_view, "packets": app.packet_view, "ai": app.ai_view,
                 "flows": app.flows_view, "investigation": app.investigation_view,
                 "statistics": app.analysis_stats_view}
        if args.workspace in {"flows", "investigation", "statistics"}:
            data = app.investigation_engine.analyze(app.packet_manager.records())
            app.investigation_data = data
            app._render_investigation_views(data)
        app.workspace.select(views[args.workspace])
        if args.workspace == "packets":
            first = app.packet_table.get_children()[0]
            app.packet_table.selection_set(first)
            app.packet_table.see(first)
            app.show_packet_details(None)
        capture_window(root, output)
        print(output)
    finally:
        app.on_closing()


if __name__ == "__main__":
    main()
