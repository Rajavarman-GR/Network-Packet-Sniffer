"""Small application dialogs with optional technical details."""

import tkinter as tk
from tkinter import ttk


def show_capture_error(root, diagnostic):
    dialog = tk.Toplevel(root)
    dialog.title(diagnostic["title"])
    dialog.transient(root)
    dialog.resizable(True, False)
    dialog.minsize(420, 170)
    frame = ttk.Frame(dialog, padding=16)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text=diagnostic["title"], font=("Segoe UI", 13, "bold")).pack(anchor="w")
    ttk.Label(frame, text=diagnostic["summary"], wraplength=520).pack(anchor="w", pady=(10, 4))
    ttk.Label(frame, text=diagnostic["action"], wraplength=520).pack(anchor="w", pady=(0, 10))
    details = ttk.Label(frame, text=diagnostic["detail"], wraplength=520)
    def toggle_details():
        if details.winfo_manager():
            details.pack_forget()
        else:
            details.pack(anchor="w", pady=(0, 10))
    ttk.Button(frame, text="Technical details", command=toggle_details).pack(anchor="w")
    ttk.Button(frame, text="Close", command=dialog.destroy).pack(anchor="e", pady=(8, 0))
    return dialog
