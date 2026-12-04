"""StatisticsMixin: owns statistics panel behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from core.dashboard_metrics import chart_data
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


class StatisticsMixin:

    def create_statistics(self):
        stats = tk.LabelFrame(self.analysis_stats_view, text="Packet Statistics", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_body"], "bold"))
        stats.pack(fill="x", padx=15, pady=(8, 15))
        self.stat_labels = {}
        stat_names = ["Captured", "Displayed", "TCP", "UDP", "DNS", "ARP", "ICMP", "ICMPv6", "Other", "Dropped", "AI Findings", "Suspicious", "High Risk", "AI Status"]
        for index, name in enumerate(stat_names):
            row, column = divmod(index, 2)
            tk.Label(stats, text=name, bg=PANEL_BG, fg="#A0A0A0", anchor="w").grid(row=row, column=column * 2, sticky="w", padx=(8, 2), pady=2)
            value = tk.Label(stats, text="Unavailable" if name == "AI Status" else "0", bg=PANEL_BG, fg="white", anchor="e", width=12 if name == "AI Status" else 8)
            value.grid(row=row, column=column * 2 + 1, sticky="e", padx=(0, 8), pady=2)
            self.stat_labels[name] = value
        self.total_packets = self.stat_labels["Captured"]
        self.tcp_packets = self.stat_labels["TCP"]
        self.udp_packets = self.stat_labels["UDP"]
        self.icmp_packets = self.stat_labels["ICMP"]
        self.dropped_packets_label = self.stat_labels["Dropped"]
        self.threats = self.stat_labels["AI Findings"]
        self.stat_labels["AI Status"].config(fg=WARNING)
        self.bandwidth = tk.Label(stats, text="Bandwidth: 0 KB/s", bg=PANEL_BG, fg="white")
        self.bandwidth.grid(row=7, column=0, columnspan=4, sticky="w", padx=8, pady=(5, 8))

    def _refresh_statistics_report(self):
        lines = ["TRAFFIC", "Packets seen: {:,}".format(self.packet_count), "Packets retained: {:,} / {:,}".format(len(self.packet_manager), self.max_packets),
                 "Dropped before processing: {:,}".format(self.dropped_packets), "",
                 "CAPTURED PROTOCOL COUNTS", "TCP: {:,}   UDP: {:,}   DNS: {:,}   ARP: {:,}".format(self.tcp_count, self.udp_count, self.dns_count, self.arp_count),
                 "ICMP: {:,}   ICMPv6: {:,}   Other: {:,}".format(self.icmp_count, self.icmpv6_count, self.other_count)]
        lines.extend(getattr(self, "_investigation_report_lines", ["", "INVESTIGATION", "Unavailable until retained packets are analyzed."]))
        self.statistics_text.delete("1.0", "end")
        self.statistics_text.insert("end", "\n".join(lines))

    def _update_statistics(self, refresh_views=True):
        self.total_packets.config(text=f"{self.packet_count:,}")
        self.stat_labels["Displayed"].config(text=f"{len(self.packet_manager):,}")
        self.tcp_packets.config(text=f"{self.tcp_count:,}")
        self.udp_packets.config(text=f"{self.udp_count:,}")
        self.stat_labels["DNS"].config(text=f"{self.dns_count:,}")
        self.stat_labels["ARP"].config(text=f"{self.arp_count:,}")
        self.icmp_packets.config(text=f"{self.icmp_count:,}")
        self.stat_labels["ICMPv6"].config(text=f"{self.icmpv6_count:,}")
        self.stat_labels["Other"].config(text=f"{self.other_count:,}")
        self.dropped_packets_label.config(text=f"{self.dropped_packets:,}")
        self.threats.config(text=f"{self.threat_count:,}")
        self.stat_labels["Suspicious"].config(text=f"{self.suspicious_count:,}")
        self.stat_labels["High Risk"].config(text=f"{self.high_risk_count:,}")
        self.stat_labels["AI Status"].config(text="Available" if self.threat_detector.is_available() else "Unavailable")

        if self.bandwidth_start_time is not None:
            elapsed = time.time() - self.bandwidth_start_time
            if elapsed > 0:
                kbps = (self.bandwidth_bytes / 1024) / elapsed
                self.bandwidth.config(text=f"Bandwidth : {kbps:.1f} KB/s")
        if refresh_views:
            self._refresh_statistics_report()
            self._update_overview()
            if hasattr(self, "_update_ai_workspace"):
                self._update_ai_workspace()

    def create_overview(self):
        self.overview_scroll_canvas = tk.Canvas(self.overview_view, bg=PANEL_BG, highlightthickness=0)
        overview_scroll = ttk.Scrollbar(self.overview_view, orient="vertical", command=self.overview_scroll_canvas.yview)
        self.overview_scroll_canvas.configure(yscrollcommand=overview_scroll.set)
        self.overview_scroll_canvas.pack(side="left", fill="both", expand=True)
        overview_scroll.pack(side="right", fill="y")
        parent = tk.Frame(self.overview_scroll_canvas, bg=PANEL_BG)
        window_id = self.overview_scroll_canvas.create_window((0, 0), window=parent, anchor="nw")
        parent.bind("<Configure>", lambda event: self.overview_scroll_canvas.configure(scrollregion=self.overview_scroll_canvas.bbox("all")))
        self.overview_scroll_canvas.bind("<Configure>", lambda event: self.overview_scroll_canvas.itemconfigure(window_id, width=event.width))
        parent.bind("<MouseWheel>", lambda event: self.overview_scroll_canvas.yview_scroll(-int(event.delta / 120), "units"))
        tk.Label(parent, text="Traffic at a glance", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_title"], "bold")).pack(anchor="w", padx=SIZES["space_lg"], pady=(SIZES["space_lg"], SIZES["space_xs"]))
        self.overview_state = tk.Label(parent, text=operation_label("idle"), bg=PANEL_BG, fg="#A0A0A0", anchor="w")
        self.overview_state.pack(anchor="w", padx=18, pady=(0, 12))
        cards = tk.Frame(parent, bg=PANEL_BG)
        cards.pack(fill="x", padx=12, pady=(0, 12))
        names = (("Packets", "packets"), ("Packets / sec", "packets_per_second"), ("Flows", "active_flows"),
                 ("Bytes analyzed", "bytes"), ("AI suspicious", "suspicious_ai"), ("AI high risk", "high_risk_ai"),
                 ("Security findings", "security_findings"))
        self.overview_metrics = {}
        for index, (label, key) in enumerate(names):
            card = tk.LabelFrame(cards, text=label, bg=PANEL_BG, fg="#A0A0A0", padx=12, pady=8)
            card.grid(row=index // 4, column=index % 4, sticky="nsew", padx=4, pady=4)
            value = tk.Label(card, text="—", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_metric"], "bold"), anchor="w")
            value.pack(fill="x")
            self.overview_metrics[key] = value
        for column in range(4):
            cards.grid_columnconfigure(column, weight=1)
        self.chart_notebook = ttk.Notebook(parent)
        self.chart_notebook.pack(fill="x", padx=16, pady=(0, 10))
        self.chart_canvases = {}
        for name in ("Traffic over time", "Protocols", "Top sources", "Observed directions"):
            canvas = tk.Canvas(self.chart_notebook, height=138, highlightthickness=0, bg=TABLE_BG)
            self.chart_notebook.add(canvas, text=name)
            self.chart_canvases[name] = canvas
            canvas.bind("<Configure>", lambda event: self._paint_dashboard_charts())
        self.chart_notebook.bind("<<NotebookTabChanged>>", lambda event: self._paint_dashboard_charts())
        self._last_dashboard_chart_refresh = 0.0
        self._dashboard_chart_data = chart_data(())
        content = tk.Frame(parent, bg=PANEL_BG)
        content.pack(fill="both", expand=True, padx=16, pady=(0, 12))
        recent_frame = tk.LabelFrame(content, text="Recent retained packets", bg=PANEL_BG, fg="white", padx=8, pady=8)
        recent_frame.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self.overview_recent = ttk.Treeview(recent_frame, columns=("Time", "Protocol", "Source", "Destination", "AI"), show="headings", height=10)
        for col, width in (("Time", 90), ("Protocol", 85), ("Source", 180), ("Destination", 180), ("AI", 110)):
            self.overview_recent.heading(col, text=col)
            self.overview_recent.column(col, width=width, minwidth=55, anchor="w", stretch=col in {"Source", "Destination"})
        self.overview_recent.pack(fill="both", expand=True)
        self.overview_recent.bind("<Double-1>", self._jump_from_overview)
        context_box = ttk.Frame(content)
        context_box.pack(side="right", fill="both", expand=True, padx=(6, 0))
        self.overview_context = tk.Text(context_box, width=38, bg=TABLE_BG, fg="white", wrap="word", relief="flat", padx=10, pady=10,
                                        font=(FONT_FAMILY, SIZES["font_body"]))
        context_scroll = ttk.Scrollbar(context_box, orient="vertical", command=self.overview_context.yview)
        self.overview_context.configure(yscrollcommand=context_scroll.set)
        self.overview_context.pack(side="left", fill="both", expand=True)
        context_scroll.pack(side="right", fill="y")
        self.overview_context.insert("end", "{}\n\n{}".format(*EMPTY_STATES["overview"]))
        self.overview_context.configure(state="disabled")

    def _paint_dashboard_charts(self):
        if not hasattr(self, "chart_notebook"):
            return
        selected = self.chart_notebook.tab(self.chart_notebook.select(), "text")
        canvas = self.chart_canvases[selected]
        canvas.delete("all")
        width = max(canvas.winfo_width(), 300)
        height = max(canvas.winfo_height(), 138)
        tokens = get_tokens(self.config.get("theme", "dark"))
        canvas.configure(bg=tokens["table"])
        data = self._dashboard_chart_data
        if selected == "Traffic over time":
            if data["time_range"][0] is None:
                canvas.create_text(18, 20, text="No timestamped packets retained yet.", anchor="w", fill=tokens["muted"])
                return
            for values, color, label, top in ((data["packets"], tokens["accent"], "Packets", 12),
                                              (data["bytes"], tokens["info"], "Bytes", 72)):
                maximum = max(values) or 1
                points = []
                for index, value in enumerate(values):
                    points.extend((16 + index * (width - 32) / max(1, len(values) - 1), top + 48 - value / maximum * 33))
                canvas.create_text(18, top, text=f"{label} (peak {max(values):,})", anchor="w", fill=tokens["text"])
                if len(points) >= 4:
                    canvas.create_line(*points, fill=color, width=2)
        else:
            key = {"Protocols": "protocols", "Top sources": "sources", "Observed directions": "pairs"}[selected]
            items = data[key][:5]
            if not items:
                canvas.create_text(18, 20, text="No retained packets for this chart yet.", anchor="w", fill=tokens["muted"])
                return
            maximum = max(count for _, count in items) or 1
            for index, (name, value) in enumerate(items):
                label = " to ".join(name) if isinstance(name, tuple) else name
                y = 18 + index * 24
                canvas.create_text(16, y, text=str(label)[:36], anchor="w", fill=tokens["text"])
                canvas.create_rectangle(width * .45, y - 6, width * .45 + (width * .43) * value / maximum,
                                        y + 6, fill=tokens["accent"], outline="")
                canvas.create_text(width - 14, y, text=str(value), anchor="e", fill=tokens["text"])

    def _update_overview(self):
        if not hasattr(self, "overview_metrics"):
            return
        elapsed = time.time() - self.bandwidth_start_time if self.bandwidth_start_time else 0
        pps = None
        if elapsed > 0 and self.capture_start_packets is not None:
            pps = (self.packet_count - self.capture_start_packets) / elapsed
        model = dashboard_model({"packets": len(self.packet_manager), "bytes": self.total_packet_bytes, "packets_per_second": pps,
            "suspicious_ai": self.suspicious_count, "high_risk_ai": self.high_risk_count}, self.investigation_data)
        for key, value in model.items():
            if key not in self.overview_metrics:
                continue
            shown = "Unavailable" if value is None else ("{:,.1f}".format(value) if key == "packets_per_second" else "{:,}".format(value))
            self.overview_metrics[key].config(text=shown)
        for item in self.overview_recent.get_children():
            self.overview_recent.delete(item)
        recent = self.packet_manager.records()[-10:]
        for record in reversed(recent):
            self.overview_recent.insert("", "end", iid=str(record["id"]), values=(record.get("timestamp"), record.get("protocol"),
                record.get("src"), record.get("dst"), self._ai_label(record)))
        self.overview_context.configure(state="normal")
        self.overview_context.delete("1.0", "end")
        if self.investigation_data is None and len(self.packet_manager):
            context = ("{} packets retained.\n\nSelect a packet in Packet Explorer for an explanation, "
                       "or analyze retained packets to populate flows and forensic findings.").format(len(self.packet_manager))
        else:
            context = getattr(self, "_overview_context_text", EMPTY_STATES["overview"][0])
        self.overview_context.insert("end", context)
        self.overview_context.configure(state="disabled")
        now = time.monotonic()
        if (now - self._last_dashboard_chart_refresh >= 1.0
                or (not self.sniffer.running and not self.pcap_loading)):
            self._last_dashboard_chart_refresh = now
            self._dashboard_chart_data = chart_data(self.packet_manager.records())
            self._paint_dashboard_charts()

    def _jump_from_overview(self, event=None):
        selected = self.overview_recent.selection()
        if selected:
            self._jump_to_packet(selected[0])
