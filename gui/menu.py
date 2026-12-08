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
        file_menu.add_command(label="Settings", command=self.open_settings)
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
                "Network Packet Sniffer\nV3 development branch",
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
            "Choose an interface and start capture, or open a PCAP file. Select a packet in Packet Explorer to read its explanation. "
            "Use Beginner, Analyst, or Technical mode; Technical Fields opens the full decoder. "
            "Inspect Network Flows and Investigation for related evidence. Behavioral findings are heuristics; ML predictions appear only when a compatible trusted model is installed.\n\n"
            "Terms: TTL is an IPv4 hop limit; SYN starts a TCP connection; ACK acknowledges data; RST resets a connection. "
            "DNS resolves names, SNI is a visible TLS server-name hint, and a TCP stream reconstructs observed connection data.",
            parent=self.root,
        )
