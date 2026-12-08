"""Analyst triage: observed trigger, supporting packets and related conversations."""

import tkinter as tk
from tkinter import ttk

from core.critical_info import review_investigation
from utils.constants import PANEL_BG, TABLE_BG
from utils.theme import FONT_FAMILY, SIZES


class CriticalInfoMixin:
    def create_critical_info(self):
        parent = self.critical_info_view
        header = tk.Frame(parent, bg=PANEL_BG)
        header.pack(fill="x", padx=14, pady=(12, 5))
        tk.Label(header, text="Triage · Imported Capture", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_subtitle"], "bold")).pack(side="left")
        tk.Button(header, text="Reanalyze", command=self.analyze_retained_packets).pack(side="right")
        self.critical_show_context = tk.BooleanVar(value=False)
        tk.Checkbutton(header, text="Show context observations", variable=self.critical_show_context,
                       command=self._populate_critical_queue, bg=PANEL_BG, fg="white",
                       selectcolor=TABLE_BG, activebackground=PANEL_BG).pack(side="right", padx=12)
        self.critical_summary = tk.Label(parent, text="Open a PCAP to analyze retained packets automatically.",
            bg=PANEL_BG, fg="white", wraplength=860, justify="left", anchor="w")
        self.critical_summary.pack(fill="x", padx=16, pady=(0, 8))

        panes = ttk.Panedwindow(parent, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=12, pady=4)
        left = tk.Frame(panes, bg=PANEL_BG)
        right = tk.Frame(panes, bg=PANEL_BG)
        panes.add(left, weight=3)
        panes.add(right, weight=2)
        tk.Label(left, text="REVIEW QUEUE", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_small"], "bold")).pack(anchor="w", padx=4, pady=(2, 5))
        box = ttk.Frame(left)
        box.pack(fill="both", expand=True)
        columns = ("Priority", "Signal", "Observed source", "Hits", "First seen", "Last seen")
        self.critical_table = ttk.Treeview(box, columns=columns, show="headings", height=4)
        for col, width in zip(columns, (95, 230, 160, 65, 150, 150)):
            self.critical_table.heading(col, text=col)
            self.critical_table.column(col, width=width, minwidth=60, anchor="w")
        vertical = ttk.Scrollbar(box, orient="vertical", command=self.critical_table.yview)
        horizontal = ttk.Scrollbar(box, orient="horizontal", command=self.critical_table.xview)
        self.critical_table.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.critical_table.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        box.grid_rowconfigure(0, weight=1)
        box.grid_columnconfigure(0, weight=1)
        self.critical_table.bind("<<TreeviewSelect>>", self._show_critical_case)
        self.critical_table.bind("<Double-1>", self._open_critical_packet)
        self.critical_table.bind("<Return>", self._open_critical_packet)

        tk.Label(right, text="WHY WAS THIS FLAGGED?", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_small"], "bold")).pack(anchor="w", padx=8, pady=(2, 5))
        details = ttk.Frame(right)
        details.pack(fill="both", expand=True, padx=6)
        self.critical_details = tk.Text(details, bg=TABLE_BG, fg="white", wrap="word", relief="flat",
                                        padx=12, pady=10, state="disabled", height=6)
        details_scroll = ttk.Scrollbar(details, orient="vertical", command=self.critical_details.yview)
        self.critical_details.configure(yscrollcommand=details_scroll.set)
        self.critical_details.pack(side="left", fill="both", expand=True)
        details_scroll.pack(side="right", fill="y")
        tk.Button(right, text="Open supporting packet", command=self._open_critical_packet).pack(anchor="e", padx=6, pady=6)

        tk.Label(parent, text="TRAFFIC CONTEXT · busiest conversations (not attack paths)",
                 bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_small"], "bold")).pack(anchor="w", padx=16, pady=(10, 2))
        self.flow_map = tk.Canvas(parent, height=110, bg=TABLE_BG, highlightthickness=0)
        self.flow_map.pack(fill="x", padx=14, pady=(0, 12))
        self.flow_map.bind("<Configure>", lambda event: self._draw_flow_map())
        self.flow_map.bind("<Button-1>", self._open_map_flow)
        parent.bind("<Configure>", self._size_critical_workspace)
        self._critical_cases = {}
        self._critical_model = {"cards": []}
        self._map_flow_ids = {}
        self._critical_flows = []
        self._set_critical_details("Select a finding to inspect its trigger, evidence and next step.")

    def _size_critical_workspace(self, event):
        roomy = event.height >= 550
        map_height = 220 if roomy else 110
        table_rows = 7 if roomy else 4
        detail_rows = 10 if roomy else 6
        if int(self.flow_map.cget("height")) != map_height:
            self.flow_map.configure(height=map_height)
        if int(self.critical_table.cget("height")) != table_rows:
            self.critical_table.configure(height=table_rows)
        if int(self.critical_details.cget("height")) != detail_rows:
            self.critical_details.configure(height=detail_rows)

    def _set_critical_details(self, content):
        self.critical_details.configure(state="normal")
        self.critical_details.delete("1.0", "end")
        self.critical_details.insert("end", content)
        self.critical_details.configure(state="disabled")

    def _render_critical_info(self, data):
        capture = self.capture_review.snapshot() if data and self.capture_review.packet_count else None
        model = review_investigation(data, self.packet_manager.records(), capture_review=capture)
        self.critical_summary.config(text=model["summary"])
        self._critical_model = model
        self._populate_critical_queue()
        self._critical_flows = model["flows"]
        self._draw_flow_map()

    def _populate_critical_queue(self):
        model = self._critical_model
        existing = self.critical_table.get_children()
        if existing:
            self.critical_table.delete(*existing)
        self._critical_cases.clear()
        visible = [case for case in model["cards"] if self.critical_show_context.get()
                   or case["priority"] != "Context" or case["kind"] == "Data quality"]
        for index, case in enumerate(visible):
            iid = str(index)
            self._critical_cases[iid] = case
            self.critical_table.insert("", "end", iid=iid,
                values=(case["priority"], case["title"], case["source"], case["count"], case["first_seen"], case["last_seen"]))
        self._set_critical_details("Select a finding to inspect why it was prioritized, the evidence and the next step." if visible else
                                   "No findings meet the current review priority. Select 'Show context observations' to inspect weaker signals. This does not establish safety.")
        self._draw_flow_map()

    def _show_critical_case(self, event=None):
        selected = self.critical_table.selection()
        case = self._critical_cases.get(selected[0]) if selected else None
        if case is None:
            return
        references = ", ".join("#" + str(pid) for pid in case["packet_ids"]) or "No retained packet link"
        lines = [case["title"], "", "PRIORITY", case["priority"] + " · " + case["priority_reason"],
                 "", "SOURCE", case["kind"], "", "WHY IT APPEARED",
                 case["trigger"], "", "RULE OR MODEL CONTEXT", case["threshold"], "",
                 "OBSERVED TRAFFIC", f"{case['source']} → {case['destination']}",
                 f"Alerted packets: {case['count']} · {case['first_seen']} to {case['last_seen']}",
                 "Available supporting packet IDs: " + references]
        if case.get("capture_wide") and case["count"] > len(case["packet_ids"]):
            lines.append("This finding covers the full imported PCAP. Most older packet bytes were evicted; selected evidence samples are pinned, and only linked IDs can be opened here.")
        if case["evidence_ids"]:
            lines.append("Evidence IDs: " + ", ".join(case["evidence_ids"]))
        if case["related_flows"]:
            lines.extend(["", "RELATED CONVERSATIONS (observed traffic)"])
            for flow in case["related_flows"]:
                lines.append("{}:{} ↔ {}:{} · {} · {:,} packets · {:,} bytes".format(
                    flow.get("source", "?"), flow.get("source_port", "?"),
                    flow.get("destination", "?"), flow.get("destination_port", "?"),
                    flow.get("protocol", "?"), flow.get("packet_count", 0), flow.get("total_bytes", 0)))
        if case["observations"]:
            lines.extend(["", "VISIBLE APPLICATION FACTS (not payload intent)", *case["observations"]])
        lines.extend(["", "NEXT CHECK", case["guidance"], "", "LIMITATION",
                      "A pattern or model output is a lead for review, not proof of an attack. Capture-wide alerts can outlive the retained packet window; conversation details cover retained packets only."])
        self._set_critical_details("\n".join(lines))
        self._draw_flow_map()

    def _draw_flow_map(self):
        canvas = self.flow_map
        canvas.delete("all")
        self._map_flow_ids.clear()
        width = max(canvas.winfo_width(), 440)
        if not self._critical_flows:
            canvas.create_text(16, 30, anchor="w", fill="#A0A0A0",
                               text="Conversations appear after a PCAP is analyzed.")
            return
        selected = self.critical_table.selection()
        case = self._critical_cases.get(selected[0]) if selected else None
        canvas.create_text(16, 17, anchor="w", fill="#A0A0A0",
                           text="Select a conversation to inspect packets and flow explanation")
        related_ids = {str(pid) for pid in case["packet_ids"]} if case else set()
        if case and not any(related_ids.intersection(str(item) for item in flow.get("packet_ids", ()))
                            for flow in self._critical_flows):
            canvas.create_text(16, 48, anchor="w", fill="#A0A0A0",
                               text="No related conversation is in the retained window. Open the supporting packet for evidence.")
            return
        shown = sorted(self._critical_flows, key=lambda flow: not bool(related_ids.intersection(
            str(item) for item in flow.get("packet_ids", ()))))[:6]
        max_rows = min(6, max(1, (canvas.winfo_height() - 46) // 30))
        for index, flow in enumerate(shown[:max_rows]):
            y = 46 + index * 30
            tag = f"map-{index}"
            self._map_flow_ids[tag] = flow
            related = bool(related_ids.intersection(str(item) for item in flow.get("packet_ids", ())))
            color = "#FBBF24" if related else "#56B6E9"
            canvas.create_text(16, y, anchor="w", fill="white", text=str(flow.get("source") or "?")[:22], tags=(tag,))
            canvas.create_line(width * .32, y, width * .57, y, fill=color, width=3 if related else 2,
                               arrow="last", tags=(tag,))
            canvas.create_text(width * .58, y, anchor="w", fill="white", text=str(flow.get("destination") or "?")[:22], tags=(tag,))
            canvas.create_text(width - 14, y, anchor="e", fill="#A0A0A0",
                               text=f"{flow.get('packet_count', 0)} · {flow.get('protocol', '?')}", tags=(tag,))

    def _open_critical_packet(self, event=None):
        selected = self.critical_table.selection()
        case = self._critical_cases.get(selected[0]) if selected else None
        if case and case["packet_id"] is not None:
            self._jump_to_packet(case["packet_id"])

    def _open_map_flow(self, event):
        tags = self.flow_map.gettags("current")
        flow = next((self._map_flow_ids[tag] for tag in tags if tag in self._map_flow_ids), None)
        if flow is None:
            return
        self.workspace.select(self.flows_view)
        for iid, candidate in getattr(self, "flow_records", {}).items():
            if candidate is flow:
                self.flow_table.selection_set(iid)
                self.flow_table.see(iid)
                self._explain_selected_flow()
                break
