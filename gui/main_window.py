import queue
import uuid
import threading
import time
import tkinter as tk
from tkinter import ttk


from ai.detector import ThreatDetector
from ai.flow_tracker import FlowTracker
from core.investigation import InvestigationEngine
from core.behavioral_heuristics import BehavioralHeuristics
from core.packet_manager import PacketManager
from core.sniffer import PacketSniffer
from gui.settings_dialog import SettingsDialog
from utils.config import load_config
from utils.constants import DARK_BG, HEADER_BG, PANEL_BG, TABLE_BG, PRIMARY, WINDOW_WIDTH, WINDOW_HEIGHT
from utils.theme import FONT_FAMILY, SIZES, apply_tk_theme, get_tokens


from gui.menu import MenuMixin
from gui.toolbar import ToolbarMixin
from gui.packet_table import PacketTableMixin
from gui.details_panel import DetailsPanelMixin
from gui.statistics_panel import StatisticsMixin
from gui.investigation_view import InvestigationViewMixin
from gui.app_controller import AppControllerMixin
from gui.statusbar import StatusbarMixin


class PacketSnifferApp(MenuMixin, ToolbarMixin, PacketTableMixin, DetailsPanelMixin, StatisticsMixin, InvestigationViewMixin, AppControllerMixin, StatusbarMixin):

    def __init__(self, root):
        self.root = root
        self.capture_source_id = uuid.uuid4().hex
        self.config = load_config()
        self.sniffer = PacketSniffer()
        self.threat_detector = ThreatDetector()
        self.flow_tracker = FlowTracker()
        self.behavioral_heuristics = BehavioralHeuristics()
        self.ai_queue = queue.Queue(maxsize=1000)
        self.ai_result_queue = queue.Queue(maxsize=1000)
        self.ai_stop_event = threading.Event()
        self.ai_thread = None
        self.ai_result_after_id = None

        self.packet_count = 0
        self.tcp_count = 0
        self.udp_count = 0
        self.icmp_count = 0
        self.threat_count = 0
        self.suspicious_count = 0
        self.high_risk_count = 0
        self.ai_skipped_count = 0
        self.dropped_packets = 0
        self.dns_count = 0
        self.arp_count = 0
        self.other_count = 0
        self.icmpv6_count = 0
        self.packet_manager = PacketManager(self._configured_max_packets())
        self.packet_queue = queue.Queue(maxsize=1000)
        self.drain_after_id = None
        self.health_after_id = None
        self.io_queue = queue.Queue(maxsize=8)
        self.pcap_cancel_event = threading.Event()
        self.shutdown_event = threading.Event()
        self._closing = False
        self.pcap_loading = False
        self.investigation_engine = InvestigationEngine(self._configured_max_packets())
        self.investigation_data = None
        self.investigation_busy = False
        self.investigation_generation = 0
        self.investigation_cancel_event = threading.Event()
        self.io_poll_after_id = None
        self.io_busy = False
        self.current_sort_col = None
        self.current_sort_desc = False
        self.max_packets = self._configured_max_packets()
        self.bandwidth_bytes = 0
        self.bandwidth_start_time = None
        self.capture_start_packets = None
        self.display_protocol_var = None
        self.display_filter = "ALL"
        self.search_keyword = ""

        self.configure_window()
        self.create_styles()
        self.create_menu()
        self.create_header()
        self.create_toolbar()
        self.create_body()
        self.create_statusbar()
        self._start_ai_worker()
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        self.root.bind("<Control-o>", lambda event: self.open_pcap())
        self.root.bind("<Control-s>", lambda event: self.export_packets())
        self.root.bind("<F5>", lambda event: self.start_capture())
        self.apply_theme()
        self._set_operation_state("idle")

    def _configured_max_packets(self):
        try:
            return max(1, int(self.config.get("max_packets", 10000)))
        except (TypeError, ValueError):
            return 10000

    def configure_window(self):
        self.root.title("Network Security Analyst Workbench")
        self.root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        self.root.minsize(1000, 650)
        self.root.configure(bg=DARK_BG)

    def create_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background=TABLE_BG,
            foreground="white",
            fieldbackground=TABLE_BG,
            rowheight=28,
        )
        style.configure(
            "Treeview.Heading",
            background=PRIMARY,
            foreground="white",
            font=(FONT_FAMILY, SIZES["font_body"], "bold"),
        )


    def create_header(self):
        self.header = tk.Frame(self.root, bg=HEADER_BG, height=70)
        header = self.header
        header.pack(fill="x")

        title = tk.Label(
            header,
            text="Network Security Analyst Workbench",
            font=(FONT_FAMILY, SIZES["font_title"], "bold"),
            bg=HEADER_BG,
            fg="white",
        )
        title.pack(side="left", padx=18, pady=(10, 0))

        subtitle = tk.Label(
            header,
            text="Packets · Conversations · Investigation",
            bg=HEADER_BG,
            fg="#A0A0A0", font=(FONT_FAMILY, SIZES["font_small"]),
        )
        subtitle.pack(anchor="w", padx=18, pady=(0, 9))
        self.capture_state_badge = tk.Label(header, text="IDLE", bg="#334155", fg="white",
                                            font=(FONT_FAMILY, SIZES["font_small"], "bold"), padx=SIZES["space_md"], pady=SIZES["space_sm"])
        self.capture_state_badge.place(relx=1.0, x=-18, y=20, anchor="ne")


    def create_body(self):
        self.body = tk.Frame(self.root, bg=DARK_BG)
        self.body.pack(fill="both", expand=True, padx=10, pady=10)

        self.sidebar = tk.Frame(self.body, width=180, bg=HEADER_BG)
        self.sidebar.pack(side="left", fill="y", padx=(0, 10))
        self.sidebar.pack_propagate(False)
        tk.Label(self.sidebar, text="WORKSPACES", bg=HEADER_BG, fg="#9CA3AF",
                 font=(FONT_FAMILY, SIZES["font_small"], "bold")).pack(anchor="w", padx=14, pady=(16, 10))
        self.workspace = ttk.Notebook(self.body)
        self.workspace.pack(side="left", fill="both", expand=True)
        self.overview_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.packet_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.ai_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.flows_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.investigation_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.analysis_stats_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.workspace.add(self.overview_view, text="Dashboard")
        self.workspace.add(self.packet_view, text="Packet Explorer")
        self.workspace.add(self.ai_view, text="AI Intelligence")
        self.workspace.add(self.flows_view, text="Network Flows")
        self.workspace.add(self.investigation_view, text="Investigation")
        self.workspace.add(self.analysis_stats_view, text="Statistics")
        for label, target in (("Dashboard", self.overview_view), ("Live Capture", self.overview_view),
                              ("Packet Explorer", self.packet_view), ("AI Intelligence", self.ai_view),
                              ("Network Flows", self.flows_view), ("Investigation", self.investigation_view),
                              ("Statistics", self.analysis_stats_view)):
            tk.Button(self.sidebar, text=label, anchor="w", relief="flat", padx=14,
                      command=lambda frame=target: self.workspace.select(frame)).pack(fill="x", padx=6, pady=2)
        tk.Button(self.sidebar, text="Settings", anchor="w", relief="flat", padx=14,
                  command=self.open_settings).pack(fill="x", padx=6, pady=(18, 2))
        tk.Button(self.sidebar, text="Getting Started", anchor="w", relief="flat", padx=14,
                  command=self.show_beginner_guide).pack(fill="x", padx=6, pady=2)

        self.packet_panes = ttk.Panedwindow(self.packet_view, orient="horizontal")
        self.packet_panes.pack(fill="both", expand=True)
        self.left_panel = tk.Frame(self.packet_panes, bg=PANEL_BG)
        self.packet_panes.add(self.left_panel, weight=4)

        self.right_panel = tk.Frame(self.packet_panes, bg=PANEL_BG, width=360)
        self.packet_panes.add(self.right_panel, weight=2)

        self.create_overview()
        self.create_packet_table()
        self.create_packet_details()
        self.create_statistics()
        self.create_investigation_views()
        self.create_ai_workspace()

    def create_ai_workspace(self):
        tk.Label(self.ai_view, text="AI Intelligence", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_title"], "bold")).pack(anchor="w", padx=20, pady=(20, 4))
        self.ai_description = tk.Label(self.ai_view, bg=PANEL_BG, fg="#A0A0A0", anchor="w",
                                       justify="left", wraplength=700)
        self.ai_description.pack(fill="x", padx=20, pady=(0, 14))
        self.ai_metrics = {}
        metrics = tk.Frame(self.ai_view, bg=PANEL_BG)
        metrics.pack(fill="x", padx=16)
        for index, name in enumerate(("Scored", "Unscored", "Suspicious", "High risk", "AI queue", "Skipped")):
            card = tk.LabelFrame(metrics, text=name, bg=PANEL_BG, fg="white", padx=12, pady=8)
            card.grid(row=0, column=index, sticky="ew", padx=4)
            value = tk.Label(card, text="0", bg=PANEL_BG, fg="white",
                             font=(FONT_FAMILY, SIZES["font_metric"], "bold"))
            value.pack(anchor="w")
            metrics.grid_columnconfigure(index, weight=1)
            self.ai_metrics[name] = value
        tk.Label(self.ai_view, text="Recent model findings", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_section"], "bold")).pack(anchor="w", padx=20, pady=(22, 8))
        self.ai_findings = ttk.Treeview(self.ai_view, columns=("Packet", "Prediction", "Confidence", "Model"),
                                        show="headings", height=12)
        for name, width in (("Packet", 90), ("Prediction", 160), ("Confidence", 130), ("Model", 180)):
            self.ai_findings.heading(name, text=name)
            self.ai_findings.column(name, width=width, anchor="w")
        self.ai_findings.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.ai_findings.bind("<Double-1>", self._jump_from_ai_finding)
        tk.Label(self.ai_view, text="Behavioral observations (heuristics)", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_section"], "bold")).pack(anchor="w", padx=20, pady=(0, 6))
        self.heuristic_findings = ttk.Treeview(self.ai_view, columns=("Packet", "Observation"),
                                                show="headings", height=5)
        self.heuristic_findings.heading("Packet", text="Packet")
        self.heuristic_findings.heading("Observation", text="Observation")
        self.heuristic_findings.column("Packet", width=90, stretch=False)
        self.heuristic_findings.column("Observation", width=650)
        self.heuristic_findings.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.heuristic_findings.bind("<Double-1>", self._jump_from_heuristic_finding)
        self._last_ai_workspace_refresh = 0.0
        self._update_ai_workspace(force=True)

    def _update_ai_workspace(self, force=False):
        if not hasattr(self, "ai_metrics"):
            return
        now = time.monotonic()
        if not force and now - self._last_ai_workspace_refresh < 0.75:
            return
        self._last_ai_workspace_refresh = now
        loader = self.threat_detector.loader
        if loader.available:
            self.ai_description.config(text=f"ML model: {loader.model_name} {loader.model_version} | Runtime schema: {loader.metadata.get('feature_schema_version', 'unknown')}. Predictions are model outputs, not confirmed incidents.")
        else:
            self.ai_description.config(text="ML Model: Not configured. Packet decoding and evidence-based explanations remain available. Install a trusted compatible runtime model and metadata to enable scoring.")
        rows = self.packet_manager.records()
        scored = [r for r in rows if (r.get("ai_result") or {}).get("available")]
        self.ai_metrics["Scored"].config(text=f"{len(scored):,}")
        self.ai_metrics["Unscored"].config(text=f"{len(rows) - len(scored):,}")
        self.ai_metrics["Suspicious"].config(text=f"{sum(r['ai_result'].get('label') == 'SUSPICIOUS' for r in scored):,}")
        self.ai_metrics["High risk"].config(text=f"{sum(r['ai_result'].get('label') == 'HIGH RISK' for r in scored):,}")
        self.ai_metrics["AI queue"].config(text=f"{self.ai_queue.qsize():,} / {self.ai_queue.maxsize:,}")
        self.ai_metrics["Skipped"].config(text=f"{self.ai_skipped_count:,}")
        existing = self.ai_findings.get_children()
        if existing:
            self.ai_findings.delete(*existing)
        findings = [r for r in scored if r["ai_result"].get("label") in {"SUSPICIOUS", "HIGH RISK"}]
        for row in findings[-200:]:
            result = row["ai_result"]
            confidence = result.get("confidence")
            self.ai_findings.insert("", "end", iid=str(row["id"]), values=(row["id"], result["label"],
                f"{confidence:.1%}" if confidence is not None else "Unavailable", result.get("model_version") or "Unknown"))
        existing = self.heuristic_findings.get_children()
        if existing:
            self.heuristic_findings.delete(*existing)
        observations = [(row["id"], finding) for row in rows for finding in row.get("heuristic_findings", ())]
        for index, (packet_id, finding) in enumerate(observations[-200:]):
            self.heuristic_findings.insert("", "end", iid=f"h-{index}", values=(packet_id, finding))

    def _jump_from_ai_finding(self, event=None):
        selected = self.ai_findings.selection()
        if selected:
            self._jump_to_packet(selected[0])

    def _jump_from_heuristic_finding(self, event=None):
        selected = self.heuristic_findings.selection()
        if selected:
            values = self.heuristic_findings.item(selected[0], "values")
            if values:
                self._jump_to_packet(values[0])


    def apply_theme(self):
        theme = self.config.get("theme", "dark")
        tokens = get_tokens(theme)
        apply_tk_theme(self.root, theme)
        self.root.configure(bg=tokens["background"])
        self.body.configure(bg=tokens["background"])
        self.header.configure(bg=tokens["navigation"])
        self.toolbar.configure(bg=tokens["surface"])
        self.sidebar.configure(bg=tokens["navigation"])
        for child in self.sidebar.winfo_children():
            try:
                child.configure(bg=tokens["navigation"], fg=tokens["text"])
            except tk.TclError:
                pass
        for child in self.header.winfo_children():
            if child is self.capture_state_badge:
                continue
            try:
                child.configure(background=tokens["navigation"], foreground=tokens["text"])
            except tk.TclError:
                pass
        protocol_colors = {"TCP": "#93C5FD" if theme == "dark" else "#1D4ED8",
                           "UDP": "#5EEAD4" if theme == "dark" else "#0F766E",
                           "DNS": "#C4B5FD" if theme == "dark" else "#6D28D9",
                           "ICMP": "#FCD34D" if theme == "dark" else "#92400E",
                           "ICMPv6": "#FCD34D" if theme == "dark" else "#92400E",
                           "ARP": "#FDBA74" if theme == "dark" else "#9A3412"}
        for name in ("TCP", "UDP", "ICMP", "ICMPv6", "DNS", "ARP", "OTHER"):
            try:
                self.packet_table.tag_configure(name, background=tokens["table"],
                                                foreground=protocol_colors.get(name, tokens["text"]))
            except tk.TclError:
                pass
        self.packet_table.tag_configure("AI_SUSPICIOUS", foreground=tokens["warning"])
        self.packet_table.tag_configure("AI_HIGH_RISK", foreground=tokens["danger"])




    def open_settings(self):
        SettingsDialog(self.root, self.config, self._apply_settings)

    def _apply_settings(self, config):
        self.config = config
        self.interface_var.set(config.get("default_interface", self.interface_var.get()))
        self.protocol_var.set(config.get("default_protocol", self.protocol_var.get()))
        self.max_packets = self._configured_max_packets()
        self.packet_manager.set_max_packets(self.max_packets)
        self.investigation_engine.max_records = self.max_packets
        self._refresh_packet_table()
        self._update_statistics()
        self.apply_theme()
        self.status.config(text="Settings updated")
