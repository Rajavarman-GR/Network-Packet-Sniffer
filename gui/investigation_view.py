"""InvestigationViewMixin: owns investigation view behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from core.flow_intelligence import explain_flow
from gui.presentation import EMPTY_STATES, dashboard_model, decoder_view_model, investigation_groups, operation_label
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


class InvestigationViewMixin:

    def create_investigation_views(self):
        flow_header = tk.Frame(self.flows_view, bg=PANEL_BG)
        flow_header.pack(fill="x", padx=14, pady=(12, 4))
        tk.Label(flow_header, text="Conversations", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_subtitle"], "bold")).pack(anchor="w")
        tk.Label(flow_header, text="Bidirectional groups from retained packets; these are not reconstructed TCP streams.",
                 bg=PANEL_BG, fg="#A0A0A0", wraplength=760, justify="left").pack(anchor="w", pady=(3, 0))
        flow_columns = ("Source", "Destination", "Src Port", "Dst Port", "Protocol", "Packets", "Bytes", "Duration")
        flow_box = ttk.Frame(self.flows_view)
        flow_box.pack(fill="both", expand=True, padx=10, pady=(5, 10))
        self.flow_box = flow_box
        self.flow_table = ttk.Treeview(flow_box, columns=flow_columns, show="headings")
        for column, width in zip(flow_columns, (190, 190, 80, 80, 85, 80, 100, 95)):
            self.flow_table.heading(column, text=column)
            self.flow_table.column(column, width=width, anchor="center")
        flow_y = ttk.Scrollbar(flow_box, orient="vertical", command=self.flow_table.yview)
        flow_x = ttk.Scrollbar(flow_box, orient="horizontal", command=self.flow_table.xview)
        self.flow_table.configure(yscrollcommand=flow_y.set, xscrollcommand=flow_x.set)
        self.flow_table.grid(row=0, column=0, sticky="nsew")
        flow_y.grid(row=0, column=1, sticky="ns")
        flow_x.grid(row=1, column=0, sticky="ew")
        flow_box.grid_rowconfigure(0, weight=1)
        flow_box.grid_columnconfigure(0, weight=1)
        self.flow_empty_label = tk.Label(self.flows_view, text=EMPTY_STATES["flows"][0] + "\n" + EMPTY_STATES["flows"][1],
                                         bg=PANEL_BG, fg="#A0A0A0", anchor="w", justify="left")
        self.flow_table.bind("<Double-1>", self._jump_from_flow)
        self.flow_table.bind("<<TreeviewSelect>>", self._explain_selected_flow)
        tk.Button(self.flows_view, text="Explain This Flow", command=self._explain_selected_flow).pack(anchor="w", padx=14)
        self.flow_explanation = tk.Text(self.flows_view, height=7, bg=TABLE_BG, fg="white", wrap="word",
                                        relief="flat", padx=12, pady=8)
        self.flow_explanation.pack(fill="x", padx=14, pady=(6, 12))
        self.flow_explanation.insert("end", "Select a conversation to see observed participants, volume, timing, and related stream evidence.")
        self.flow_explanation.configure(state="disabled")

        controls = tk.Frame(self.investigation_view, bg=PANEL_BG)
        controls.pack(fill="x", padx=10, pady=8)
        tk.Button(controls, text="Analyze retained packets", command=self.analyze_retained_packets).pack(side="left")
        tk.Button(controls, text="Export summary", command=self.export_investigation_summary).pack(side="left", padx=8)
        tk.Button(controls, text="Cancel analysis", command=lambda: self.investigation_cancel_event.set()).pack(side="left")
        self.cancel_pcap_button = tk.Button(controls, text="Cancel PCAP load", command=self.cancel_pcap_load, state="disabled")
        self.cancel_pcap_button.pack(side="left", padx=(8, 0))
        tk.Label(controls, text="Analysis uses bounded retained packets; select a row and double-click to open its packet.",
                 bg=PANEL_BG, fg="#A0A0A0").pack(side="left", padx=10)
        self.investigation_summary = tk.Label(self.investigation_view,
            text="No investigation results yet. Analysis covers retained packets only.",
            bg=PANEL_BG, fg="#A0A0A0", anchor="w", justify="left", wraplength=1000)
        self.investigation_summary.pack(fill="x", padx=14, pady=(4, 8))
        self.evidence_notebook = ttk.Notebook(self.investigation_view)
        self.evidence_notebook.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.evidence_tables = {}
        self.evidence_packet_ids = {}
        self.evidence_empty_labels = {}
        for group in ("DNS", "HTTP", "TLS", "TCP Streams", "AI Findings", "Security Findings", "Timeline"):
            frame = tk.Frame(self.evidence_notebook, bg=PANEL_BG)
            self.evidence_notebook.add(frame, text=group)
            empty_key = "timeline" if group == "Timeline" else group.casefold().split()[0]
            heading, helper = EMPTY_STATES.get(empty_key, EMPTY_STATES["findings"])
            empty_label = tk.Label(frame, text="{}\n{}".format(heading, helper), bg=PANEL_BG, fg="#A0A0A0", justify="left", anchor="w")
            empty_label.pack(fill="x", padx=12, pady=10)
            self.evidence_empty_labels[group] = empty_label
            # The tab frame packs its empty-state label and the table container.
            # Keep the table and its scrollbars together under the grid-managed container.
            table_box = ttk.Frame(frame)
            table_box.pack(fill="both", expand=True, padx=6, pady=6)
            table = ttk.Treeview(table_box, columns=("Time", "Type", "Details", "Source", "Destination", "Packet"), show="headings")
            widths = {"Time": 145, "Type": 150, "Details": 360, "Source": 165, "Destination": 165, "Packet": 85}
            for column in table["columns"]:
                table.heading(column, text=column)
                table.column(column, width=widths[column], minwidth=70, anchor="w", stretch=column in {"Details", "Source", "Destination"})
            yscroll = ttk.Scrollbar(table_box, orient="vertical", command=table.yview)
            xscroll = ttk.Scrollbar(table_box, orient="horizontal", command=table.xview)
            table.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
            table.grid(row=0, column=0, sticky="nsew")
            yscroll.grid(row=0, column=1, sticky="ns")
            xscroll.grid(row=1, column=0, sticky="ew")
            table_box.grid_rowconfigure(0, weight=1)
            table_box.grid_columnconfigure(0, weight=1)
            table.bind("<Double-1>", self._jump_from_grouped_evidence)
            self.evidence_tables[group] = table
            self.evidence_packet_ids[table] = {}

        self.statistics_text = tk.Text(self.analysis_stats_view, bg=TABLE_BG, fg="white", wrap="word", relief="flat", padx=16, pady=14)
        statistics_scroll = ttk.Scrollbar(self.analysis_stats_view, orient="vertical", command=self.statistics_text.yview)
        self.statistics_text.configure(yscrollcommand=statistics_scroll.set)
        self.statistics_text.pack(side="left", fill="both", expand=True, padx=(10, 0), pady=10)
        statistics_scroll.pack(side="right", fill="y", padx=(0, 10), pady=10)
        self._render_investigation_views(None)

    def _render_investigation_views(self, data, refresh_dashboard=True):
        for _ in self._render_investigation_views_steps(data, refresh_dashboard):
            pass

    def _start_investigation_render(self, data, generation):
        """Render a completed analysis in short Tk callbacks."""
        steps = self._render_investigation_views_steps(data)

        def advance():
            self._investigation_render_after_id = None
            if self._closing or generation != self.investigation_generation:
                return
            deadline = time.perf_counter() + 0.015
            try:
                while time.perf_counter() < deadline:
                    next(steps)
            except StopIteration:
                self.investigation_busy = False
                self._set_operation_state("completed", "analyzed {:,} retained packets".format(data["packet_count"]))
                return
            self._investigation_render_after_id = self.root.after(5, advance)

        advance()

    def _render_investigation_views_steps(self, data, refresh_dashboard=True):
        existing = self.flow_table.get_children()
        if existing:
            self.flow_table.delete(*existing)
        for group, table in self.evidence_tables.items():
            existing = table.get_children()
            if existing:
                table.delete(*existing)
            self.evidence_packet_ids[table].clear()
        if data is not None:
            yield
        if data is None:
            self._render_critical_info(None)
            self._set_flow_explanation("Select a conversation after analyzing retained packets.")
            self.flow_empty_label.pack(fill="x", padx=14, pady=(0, 10), before=self.flow_box)
            self.investigation_summary.config(text="No investigation results yet. Analysis covers retained packets only.")
            self._investigation_report_lines = ["", "INVESTIGATION", "Unavailable until retained packets are analyzed."]
            self._overview_context_text = "{}\n\n{}".format(*EMPTY_STATES["overview"])
            if refresh_dashboard:
                self._refresh_statistics_report()
                self._update_overview()
            return
        self.flow_packet_ids = {}
        self.flow_records = {}
        if data["flows"]:
            self.flow_empty_label.pack_forget()
        else:
            self.flow_empty_label.pack(fill="x", padx=14, pady=(0, 10), before=self.flow_box)
        for index, flow in enumerate(data["flows"]):
            iid = "flow:{}".format(index)
            self.flow_packet_ids[iid] = flow["packet_ids"]
            self.flow_records[iid] = flow
            self.flow_table.insert("", "end", iid=iid, values=(flow["source"], flow["destination"], flow["source_port"],
                flow["destination_port"], flow["protocol"], flow["packet_count"], flow["total_bytes"], "{:.3f}s".format(flow["duration"])))
            if index % 256 == 255:
                yield
        yield
        groups = investigation_groups(data)
        yield
        for group, rows in groups.items():
            table = self.evidence_tables[group]
            if rows:
                self.evidence_empty_labels[group].pack_forget()
            else:
                self.evidence_empty_labels[group].pack(fill="x", padx=12, pady=10)
            for index, values in enumerate(rows):
                iid = "{}:{}".format(group.replace(" ", "_").lower(), index)
                table.insert("", "end", iid=iid, values=values[:6])
                self.evidence_packet_ids[table][iid] = values[6]
                if index % 256 == 255:
                    yield
        yield
        protocols = {}
        for record in data["analyses"]:
            protocol = record["metadata"].get("protocol", "OTHER")
            protocols[protocol] = protocols.get(protocol, 0) + 1
        ai_findings = sum(item["source_type"] == "ai" for item in data["findings"])
        decoder_findings = len(data["findings"]) - ai_findings
        self.investigation_summary.config(text=("Analyzed {:,} retained packets · {} conversations · {} DNS · {} HTTP · {} TLS · {} AI findings · {} heuristic findings"
            .format(data["packet_count"], len(data["flows"]), len(data["dns"]), len(data["http"]), len(data["tls"]), ai_findings, decoder_findings)))
        self._investigation_report_lines = ["", "INVESTIGATION (RETAINED WINDOW)",
            "Analyzed packets: {:,}".format(data["packet_count"]), "Analyzed bytes: {:,}".format(data["total_bytes"]),
            "Bidirectional conversations: {:,}".format(len(data["flows"])),
            "DNS: {:,}   HTTP: {:,}   TLS: {:,}".format(len(data["dns"]), len(data["http"]), len(data["tls"])), "", "PROTOCOL DISTRIBUTION"]
        self._investigation_report_lines.extend("{}: {:,}".format(name, count) for name, count in sorted(protocols.items()))
        self._investigation_report_lines.extend(["", "TOP TALKERS"])
        self._investigation_report_lines.extend("{} — {:,} packets / {:,} bytes".format(item["source"], item["packet_count"], item["byte_count"]) for item in data["top_talkers"][:10])
        self._investigation_report_lines.extend(["", "SECURITY / AI", "AI classifications: {:,}".format(ai_findings),
            "Decoder heuristic observations: {:,}".format(decoder_findings),
            "AI and heuristic sources remain distinct; neither count is a confirmed attack total."])
        self._overview_context_text = "PROTOCOL DISTRIBUTION\n{}\n\nTOP TALKERS\n{}\n\nRECENT FINDINGS\n{}".format(
            "\n".join("{}: {:,}".format(k, v) for k, v in sorted(protocols.items())) or "No protocol records",
            "\n".join("{} · {:,} packets".format(row["source"], row["packet_count"]) for row in data["top_talkers"][:5]) or "No endpoint data",
            "\n".join("{}: {}".format("AI" if item["source_type"] == "ai" else "Heuristic", item.get("details", {}).get("label") or item.get("details", {}).get("message", "Observation")) for item in data["findings"][-5:]) or "No findings in this retained analysis.")
        yield
        self._refresh_statistics_report()
        yield
        self._update_overview()
        self._render_critical_info(data)
        limitations = data.get('limitations', {})
        self.investigation_summary.config(text=self.investigation_summary.cget('text') +
            ' · {} streams · AI absent: {} · Cancelled: {} · Discarded lifetimes: {}'.format(
                len(data.get('streams', ())), limitations.get('missing_ai_results', 0),
                limitations.get('cancelled', False), limitations.get('discarded_connections', 0)))

    def export_investigation_summary(self):
        from tkinter import filedialog, messagebox
        from core.investigation_export import export_investigation
        if not self.investigation_data:
            messagebox.showinfo('Export summary', 'Analyze retained packets first.')
            return
        path = filedialog.asksaveasfilename(defaultextension='.json', filetypes=[('JSON summary', '*.json')])
        if path:
            try:
                export_investigation(self.investigation_data, path)
                self.status.config(text='Investigation summary exported; sensitive payload fields omitted.')
            except (OSError, ValueError, TypeError) as exc:
                messagebox.showerror('Export summary', str(exc))

    def _jump_from_grouped_evidence(self, event=None):
        table = event.widget if event is not None else self.evidence_tables.get(self.evidence_notebook.tab(self.evidence_notebook.select(), "text"))
        if table is None:
            return
        selected = table.selection()
        if selected:
            self._jump_to_packet(self.evidence_packet_ids.get(table, {}).get(selected[0]))

    def _jump_to_packet(self, packet_id):
        if packet_id is None:
            return
        iid = str(packet_id)
        if not self.packet_table.exists(iid) and self.packet_manager.get(iid) is not None:
            self.search_entry.delete(0, "end")
            self.display_protocol_var.set("ALL")
            self.search_keyword = ""
            self.display_filter = "ALL"
            self._refresh_packet_table()
        if not self.packet_table.exists(iid):
            row = self.packet_manager.get(iid)
            if row is not None:
                visible = self.packet_table.get_children()
                if visible:
                    self.packet_table.delete(visible[0])
                self.packet_table.insert("", "end", iid=iid, values=self._row_values(row), tags=self._row_tags(row))
        if self.packet_table.exists(iid):
            self.workspace.select(self.packet_view)
            self.packet_table.selection_set(iid)
            self.packet_table.focus(iid)
            self.packet_table.see(iid)
            self.show_packet_details(None)

    def _jump_from_investigation(self, event=None):
        self._jump_from_grouped_evidence(event)

    def _jump_from_flow(self, event=None):
        selected = self.flow_table.selection()
        if selected:
            packet_ids = getattr(self, "flow_packet_ids", {}).get(selected[0], [])
            if packet_ids:
                self._jump_to_packet(packet_ids[0])

    def _set_flow_explanation(self, text):
        self.flow_explanation.configure(state="normal")
        self.flow_explanation.delete("1.0", "end")
        self.flow_explanation.insert("end", text)
        self.flow_explanation.configure(state="disabled")

    def _explain_selected_flow(self, event=None):
        selected = self.flow_table.selection()
        flow = getattr(self, "flow_records", {}).get(selected[0]) if selected else None
        if flow is None:
            self._set_flow_explanation("Select a conversation to explain.")
            return
        details = explain_flow(flow, (self.investigation_data or {}).get("streams", ()))
        self._set_flow_explanation("{}\n\n{}\n\n{}\n{}".format(
            details["summary"], "\n".join(details["facts"]), details["limitations"], details["guidance"]))
