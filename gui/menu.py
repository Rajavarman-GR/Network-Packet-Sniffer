"""MenuMixin: owns menu behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox


class MenuMixin:

    def create_menu(self):
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="New Capture", command=self.new_capture)
        file_menu.add_command(label="Open PCAP", command=self.open_pcap)
        file_menu.add_separator()
        file_menu.add_command(label="Export", command=self.export_packets)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_closing)

        capture_menu = tk.Menu(menubar, tearoff=0)
        capture_menu.add_command(label="Start Capture", command=self.start_capture)
        capture_menu.add_command(label="Stop Capture", command=self.stop_capture)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="Getting Started", command=self.show_beginner_guide)
        help_menu.add_separator()
        help_menu.add_command(
            label="About",
            command=lambda: messagebox.showinfo(
                "About",
                "Network Packet Sniffer\nVersion 2.0",
            ),
        )

        menubar.add_cascade(label="File", menu=file_menu)
        menubar.add_cascade(label="Capture", menu=capture_menu)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

    def show_beginner_guide(self):
        """Show the concise first-use glossary without interrupting capture."""
        messagebox.showinfo(
            "Getting Started",
            "A packet is one unit of network traffic. Its source and destination identify endpoints; ports commonly identify services. "
            "A protocol defines how devices format and exchange messages. A flow groups related packets into a conversation.\n\n"
            "Select a packet and open Decode Packet. Beginner explains its protocol stack; Analyst shows decoded application details; "
            "Technical / Raw shows Scapy fields and payload bytes. Security findings are heuristic evidence, while AI results are separate model outputs.",
            parent=self.root,
        )
