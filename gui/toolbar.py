"""ToolbarMixin: owns toolbar behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from core.interfaces import get_network_interfaces, resolve_scapy_interface
from utils.constants import (
    DARK_BG,
    HEADER_BG,
    PANEL_BG,
    TABLE_BG,
    PRIMARY,
    SUCCESS,
    ERROR,
    WARNING,
    WINDOW_WIDTH,
    WINDOW_HEIGHT,
)
from utils.theme import FONT_FAMILY, SIZES, apply_tk_theme, get_tokens


class ToolbarMixin:

    def create_toolbar(self):
        toolbar = tk.Frame(self.root, bg=PANEL_BG, height=65)
        self.toolbar = toolbar
        toolbar.pack(fill="x", padx=10, pady=(5, 0))

        tk.Label(toolbar, text="Interface", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_body"])).grid(row=0, column=0, padx=(SIZES["space_md"], SIZES["space_xs"]), pady=SIZES["space_md"])

        self.interface_var = tk.StringVar(value=self.config.get("default_interface", ""))
        self.interface_combo = ttk.Combobox(toolbar, textvariable=self.interface_var, width=28, state="readonly")
        self.interface_combo["values"] = get_network_interfaces()
        if self.interface_combo["values"]:
            if self.interface_var.get() in self.interface_combo["values"]:
                self.interface_combo.set(self.interface_var.get())
            else:
                self.interface_combo.current(0)
        self.interface_combo.grid(row=0, column=1, sticky="ew", padx=(0, 8))

        tk.Label(toolbar, text="Capture filter", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_body"])).grid(row=0, column=2, padx=(SIZES["space_lg"], SIZES["space_xs"]))

        self.protocol_var = tk.StringVar(value=self.config.get("default_protocol", "ALL"))
        self.protocol_combo = ttk.Combobox(
            toolbar,
            textvariable=self.protocol_var,
            width=12,
            state="readonly",
            values=["ALL", "TCP", "UDP", "ICMP", "ARP", "DNS", "ICMPv6"],
        )
        self.protocol_combo.grid(row=0, column=3)
        self.protocol_combo.bind("<<ComboboxSelected>>", lambda event: self._set_status_capture_filter())

        self.start_button = tk.Button(
            toolbar,
            text="▶ Start",
            command=self.start_capture,
            bg=SUCCESS,
            fg="white",
            width=12,
            relief="flat",
            font=(FONT_FAMILY, SIZES["font_body"], "bold"),
        )
        self.start_button.grid(row=0, column=4, padx=(20, 8))

        self.stop_button = tk.Button(
            toolbar,
            text="■ Stop",
            command=self.stop_capture,
            bg=ERROR,
            fg="white",
            width=12,
            relief="flat",
            font=(FONT_FAMILY, SIZES["font_body"], "bold"),
            state="disabled",
        )
        self.stop_button.grid(row=0, column=5, padx=5)

        action_row = tk.Frame(toolbar, bg=PANEL_BG)
        action_row.grid(row=1, column=0, columnspan=6, sticky="w", padx=12, pady=(0, 8))
        self.export_button = tk.Button(
            action_row,
            text="Export",
            command=self.export_packets,
            bg=PRIMARY,
            fg="white",
            width=12,
            relief="flat",
            font=(FONT_FAMILY, SIZES["font_body"]),
        )
        self.export_button.pack(side="left", padx=(0, 8))

        self.open_pcap_button = tk.Button(
            action_row, text="Open PCAP", command=self.open_pcap, bg=PRIMARY, fg="white",
            width=11, relief="flat", font=(FONT_FAMILY, SIZES["font_body"]),
        )
        self.open_pcap_button.pack(side="left", padx=(0, 8))

        self.cancel_load_button = tk.Button(action_row, text="Cancel Load", command=self.cancel_pcap_load,
                                            bg=ERROR, fg="white", width=10, relief="flat",
                                            font=(FONT_FAMILY, SIZES["font_body"]), state="disabled")
        self.cancel_load_button.pack(side="left", padx=(0, 8))

        self.settings_button = tk.Button(
            action_row,
            text="Settings",
            command=self.open_settings,
            bg=WARNING,
            fg="black",
            width=12,
            relief="flat",
            font=(FONT_FAMILY, SIZES["font_body"]),
        )
        self.settings_button.pack(side="left")
        for column in range(6):
            toolbar.grid_columnconfigure(column, weight=0)
        toolbar.grid_columnconfigure(1, minsize=240)
