"""Automatic PCAP review and a bounded, interactive conversation map."""

import tkinter as tk
from tkinter import ttk

from core.critical_info import review_investigation
from utils.constants import PANEL_BG, TABLE_BG
from utils.theme import FONT_FAMILY, SIZES


class CriticalInfoMixin:
    def create_critical_info(self):
        parent = self.critical_info_view
        tk.Label(parent, text="Critical Info · Automatic Review", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_subtitle"], "bold")).pack(anchor="w", padx=16, pady=(14, 5))
        self.critical_summary = tk.Label(parent, text="Open a PCAP to analyze retained packets automatically.",
            bg=PANEL_BG, fg="white", wraplength=900, justify="left", anchor="w")
        self.critical_summary.pack(fill="x", padx=16, pady=(0, 8))
        tk.Button(parent, text="Refresh analysis (including recent ML results)",
                  command=self.analyze_retained_packets).pack(anchor="w", padx=16, pady=(0, 8))
        tk.Label(parent, text="Review leads · double-click a packet to inspect its evidence", bg=PANEL_BG,
                 fg="white").pack(anchor="w", padx=16)
        box = ttk.Frame(parent)
        box.pack(fill="both", expand=True, padx=14, pady=6)
        columns = ("Type", "Observation", "Why review", "Packet")
        self.critical_table = ttk.Treeview(box, columns=columns, show="headings", height=7)
        for col, width in zip(columns, (155, 280, 520, 75)):
            self.critical_table.heading(col, text=col)
            self.critical_table.column(col, width=width, anchor="w")
        vertical = ttk.Scrollbar(box, orient="vertical", command=self.critical_table.yview)
        horizontal = ttk.Scrollbar(box, orient="horizontal", command=self.critical_table.xview)
        self.critical_table.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.critical_table.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        box.grid_rowconfigure(0, weight=1)
        box.grid_columnconfigure(0, weight=1)
        self.critical_table.bind("<Double-1>", self._open_critical_packet)
        tk.Label(parent, text="Conversation map · arrows show observed participants, not attack paths",
                 bg=PANEL_BG, fg="white").pack(anchor="w", padx=16, pady=(8, 2))
        self.flow_map = tk.Canvas(parent, height=230, bg=TABLE_BG, highlightthickness=0)
        self.flow_map.pack(fill="x", padx=14, pady=(0, 14))
        self.flow_map.bind("<Configure>", lambda event: self._draw_flow_map())
        self.flow_map.bind("<Button-1>", self._open_map_flow)
        self._critical_packet_ids = {}
        self._map_flow_ids = {}
        self._critical_flows = []

    def _render_critical_info(self, data):
        model = review_investigation(data, self.packet_manager.records())
        self.critical_summary.config(text=model["summary"])
        existing = self.critical_table.get_children()
        if existing:
            self.critical_table.delete(*existing)
        self._critical_packet_ids.clear()
        for index, card in enumerate(model["cards"]):
            iid = str(index)
            self._critical_packet_ids[iid] = card["packet_id"]
            self.critical_table.insert("", "end", iid=iid, values=(card["kind"], card["title"],
                card["detail"], "#" + str(card["packet_id"]) if card["packet_id"] is not None else "—"))
        self._critical_flows = model["flows"]
        self._draw_flow_map()

    def _draw_flow_map(self):
        canvas = self.flow_map
        canvas.delete("all")
        self._map_flow_ids.clear()
        width = max(canvas.winfo_width(), 440)
        if not self._critical_flows:
            canvas.create_text(16, 30, anchor="w", fill="#A0A0A0",
                               text="Conversations appear here after a PCAP is analyzed.")
            return
        canvas.create_text(16, 17, anchor="w", fill="#A0A0A0",
                           text="Top conversations by packet count · select a line to inspect the flow")
        visible = self._critical_flows[:6]
        for index, flow in enumerate(visible):
            y = 46 + index * 30
            tag = f"map-{index}"
            self._map_flow_ids[tag] = flow
            source = str(flow.get("source") or "?")[:24]
            target = str(flow.get("destination") or "?")[:24]
            canvas.create_text(16, y, anchor="w", fill="white", text=source, tags=(tag,))
            canvas.create_line(width * .34, y, width * .59, y, fill="#56B6E9", width=2,
                               arrow="last", tags=(tag,))
            canvas.create_text(width * .60, y, anchor="w", fill="white", text=target, tags=(tag,))
            canvas.create_text(width - 14, y, anchor="e", fill="#A0A0A0",
                               text=f"{flow.get('packet_count', 0)} · {flow.get('protocol', '?')}", tags=(tag,))

    def _open_critical_packet(self, event=None):
        selection = self.critical_table.selection()
        if selection:
            self._jump_to_packet(self._critical_packet_ids.get(selection[0]))

    def _open_map_flow(self, event):
        tags = self.flow_map.gettags("current")
        flow = next((self._map_flow_ids[tag] for tag in tags if tag in self._map_flow_ids), None)
        if flow is None:
            return
        self.workspace.select(self.flows_view)
        for iid, candidate in self.flow_records.items():
            if candidate is flow:
                self.flow_table.selection_set(iid)
                self.flow_table.see(iid)
                self._explain_selected_flow()
                break
