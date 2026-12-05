from core import scapy_bootstrap  # before any module importing scapy.all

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
from gui.critical_info_view import CriticalInfoMixin


class PacketSnifferApp(MenuMixin, ToolbarMixin, PacketTableMixin, DetailsPanelMixin, StatisticsMixin, InvestigationViewMixin, CriticalInfoMixin, AppControllerMixin, StatusbarMixin):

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
        self.capture_start_queue = queue.Queue(maxsize=1)
        self.capture_start_thread = None
        self.capture_start_after_id = None
        self.capture_cleanup_after_id = None
        self.capture_start_pending = False
        self.capture_start_cancelled = False
        self.capture_start_timeout_reported = False
        self.capture_start_deadline = None

        self.packet_count = 0
        self.total_packet_bytes = 0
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
        self._pending_pcap_batch = None
        self._last_pcap_progress_update = 0.0
        self._investigation_render_after_id = None
        self._packet_table_refresh_after_id = None
        self._pending_table_refresh_done = None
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
        screen_width, screen_height = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
        width = min(WINDOW_WIDTH, max(900, screen_width - 40))
        height = min(WINDOW_HEIGHT, max(550, screen_height - 100))
        self.root.geometry(f"{width}x{height}+{max(0, (screen_width-width)//2)}+{max(0, (screen_height-height)//2-20)}")
        self.root.minsize(min(1000, width), min(600, height))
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
        title_stack = tk.Frame(header, bg=HEADER_BG)
        title_stack.pack(side="left", padx=18, pady=8)

        title = tk.Label(
            title_stack,
            text="Network Security Analyst Workbench",
            font=(FONT_FAMILY, SIZES["font_title"], "bold"),
            bg=HEADER_BG,
            fg="white",
        )
        title.pack(anchor="w")

        subtitle = tk.Label(
            title_stack,
            text="Packets · Conversations · Investigation",
            bg=HEADER_BG,
            fg="#A0A0A0", font=(FONT_FAMILY, SIZES["font_small"]),
        )
        subtitle.pack(anchor="w", pady=(2, 0))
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
        self.critical_info_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.workspace.add(self.overview_view, text="Dashboard")
        self.workspace.add(self.packet_view, text="Packet Explorer")
        self.workspace.add(self.ai_view, text="AI Intelligence")
        self.workspace.add(self.flows_view, text="Network Flows")
        self.workspace.add(self.investigation_view, text="Investigation")
        self.workspace.add(self.analysis_stats_view, text="Statistics")
        self.workspace.add(self.critical_info_view, text="Critical Info")
        self.workspace.bind("<<NotebookTabChanged>>", self._on_workspace_change)
        for label, target in (("Dashboard", self.overview_view), ("Live Capture", self.overview_view),
                              ("Packet Explorer", self.packet_view), ("AI Intelligence", self.ai_view),
                              ("Network Flows", self.flows_view), ("Investigation", self.investigation_view),
                              ("Statistics", self.analysis_stats_view), ("Critical Info", self.critical_info_view)):
            tk.Button(self.sidebar, text=label, anchor="w", relief="flat", padx=14,
                      command=lambda frame=target: self.workspace.select(frame)).pack(fill="x", padx=6, pady=2)
        tk.Button(self.sidebar, text="Settings", anchor="w", relief="flat", padx=14,
                  command=self.open_settings).pack(fill="x", padx=6, pady=(18, 2))
        tk.Button(self.sidebar, text="Getting Started", anchor="w", relief="flat", padx=14,
                  command=self.show_beginner_guide).pack(fill="x", padx=6, pady=2)

        self.packet_panes = ttk.Panedwindow(self.packet_view, orient="horizontal")
        self.packet_panes.pack(fill="both", expand=True)
        self.left_panel = tk.Frame(self.packet_panes, bg=PANEL_BG)
        self.packet_panes.add(self.left_panel, weight=3)

        self.right_panel = tk.Frame(self.packet_panes, bg=PANEL_BG, width=360)
        self.packet_panes.add(self.right_panel, weight=2)
        self.packet_panes.bind("<Configure>", self._size_packet_inspector)

        self.create_overview()
        self.create_packet_table()
        self.create_packet_details()
        self.create_statistics()
        self.create_critical_info()
        self.create_investigation_views()
        self.create_ai_workspace()

    def _size_packet_inspector(self, event):
        """Keep the explanation readable when the window reaches its minimum size."""
        if event.width >= 760:
            target = event.width - 350
            if self.packet_panes.sashpos(0) > target:
                self.packet_panes.sashpos(0, target)

    def create_ai_workspace(self):
        self.ai_scroll_canvas = tk.Canvas(self.ai_view, bg=PANEL_BG, highlightthickness=0)
        ai_scroll = ttk.Scrollbar(self.ai_view, orient="vertical", command=self.ai_scroll_canvas.yview)
        self.ai_scroll_canvas.configure(yscrollcommand=ai_scroll.set)
        self.ai_scroll_canvas.pack(side="left", fill="both", expand=True)
        ai_scroll.pack(side="right", fill="y")
        parent = tk.Frame(self.ai_scroll_canvas, bg=PANEL_BG)
        window_id = self.ai_scroll_canvas.create_window((0, 0), window=parent, anchor="nw")
        parent.bind("<Configure>", lambda event: self.ai_scroll_canvas.configure(scrollregion=self.ai_scroll_canvas.bbox("all")))
        self.ai_scroll_canvas.bind("<Configure>", lambda event: self.ai_scroll_canvas.itemconfigure(window_id, width=event.width))
        parent.bind("<MouseWheel>", lambda event: self.ai_scroll_canvas.yview_scroll(-int(event.delta / 120), "units"))
        tk.Label(parent, text="AI Intelligence", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_title"], "bold")).pack(anchor="w", padx=20, pady=(20, 4))
        self.ai_description = tk.Label(parent, bg=PANEL_BG, fg="#A0A0A0", anchor="w",
                                       justify="left", wraplength=700)
        self.ai_description.pack(fill="x", padx=20, pady=(0, 14))
        self.ai_metrics = {}
        metrics = tk.Frame(parent, bg=PANEL_BG)
        metrics.pack(fill="x", padx=16)
        for index, name in enumerate(("Scored", "Pending", "Unavailable", "Failed",
                                      "Suspicious", "High risk", "AI queue", "Skipped")):
            card = tk.LabelFrame(metrics, text=name, bg=PANEL_BG, fg="white", padx=12, pady=8)
            card.grid(row=index // 4, column=index % 4, sticky="ew", padx=4, pady=3)
            value = tk.Label(card, text="0", bg=PANEL_BG, fg="white",
                             font=(FONT_FAMILY, SIZES["font_metric"], "bold"))
            value.pack(anchor="w")
            metrics.grid_columnconfigure(index % 4, weight=1)
            self.ai_metrics[name] = value
        tk.Label(parent, text="Recent model findings", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_section"], "bold")).pack(anchor="w", padx=20, pady=(22, 8))
        self.ai_findings_empty = tk.Label(parent, text="No model findings in retained packets.",
                                          bg=PANEL_BG, fg="#A0A0A0", anchor="w")
        self.ai_findings_empty.pack(fill="x", padx=20)
        self.ai_findings = ttk.Treeview(parent, columns=("Packet", "Prediction", "Confidence", "Model"),
                                        show="headings", height=7)
        for name, width in (("Packet", 90), ("Prediction", 160), ("Confidence", 130), ("Model", 180)):
            self.ai_findings.heading(name, text=name)
            self.ai_findings.column(name, width=width, anchor="w")
        self.ai_findings.pack(fill="x", padx=20, pady=(0, 12))
        self.ai_findings.bind("<Double-1>", self._jump_from_ai_finding)
        tk.Label(parent, text="Behavioral observations (heuristics)", bg=PANEL_BG, fg="white",
                 font=(FONT_FAMILY, SIZES["font_section"], "bold")).pack(anchor="w", padx=20, pady=(0, 6))
        self.heuristic_empty = tk.Label(parent, text="No behavioral sequence has reached a finding threshold.",
                                        bg=PANEL_BG, fg="#A0A0A0", anchor="w")
        self.heuristic_empty.pack(fill="x", padx=20)
        self.heuristic_findings = ttk.Treeview(parent, columns=("Packet", "Observation"),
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
            missing = not loader.model_path.is_file() and not loader.metadata_path.is_file()
            if missing:
                description = "ML Model: Not configured. Packet decoding and evidence-based explanations remain available. Install a trusted compatible runtime model and metadata to enable scoring."
            else:
                description = f"ML Model: Incompatible or incomplete ({loader.error or 'load failed'}). Check the trusted model and metadata. Deterministic analysis remains available."
            self.ai_description.config(text=description)
        rows = self.packet_manager.records()
        scored = [r for r in rows if (r.get("ai_result") or {}).get("available")]
        self.ai_metrics["Scored"].config(text=f"{len(scored):,}")
        pending = sum(r.get("ai_result") is None for r in rows)
        failed = sum((r.get("ai_result") or {}).get("status") == "PREDICTION_FAILED" for r in rows)
        self.ai_metrics["Pending"].config(text=f"{pending:,}")
        self.ai_metrics["Failed"].config(text=f"{failed:,}")
        self.ai_metrics["Unavailable"].config(text=f"{len(rows) - len(scored) - pending - failed:,}")
        self.ai_metrics["Suspicious"].config(text=f"{sum(r['ai_result'].get('label') == 'SUSPICIOUS' for r in scored):,}")
        self.ai_metrics["High risk"].config(text=f"{sum(r['ai_result'].get('label') == 'HIGH RISK' for r in scored):,}")
        self.ai_metrics["AI queue"].config(text=f"{self.ai_queue.qsize():,} / {self.ai_queue.maxsize:,}")
        self.ai_metrics["Skipped"].config(text=f"{self.ai_skipped_count:,}")
        existing = self.ai_findings.get_children()
        if existing:
            self.ai_findings.delete(*existing)
        findings = [r for r in scored if r["ai_result"].get("label") in {"SUSPICIOUS", "HIGH RISK"}]
        self.ai_findings_empty.config(text="No compatible model is configured." if not loader.available else
                                      "No suspicious model predictions in retained packets." if not findings else "")
        for row in findings[-200:]:
            result = row["ai_result"]
            confidence = result.get("confidence")
            self.ai_findings.insert("", "end", iid=str(row["id"]), values=(row["id"], result["label"],
                f"{confidence:.1%}" if confidence is not None else "Unavailable", result.get("model_version") or "Unknown"))
        existing = self.heuristic_findings.get_children()
        if existing:
            self.heuristic_findings.delete(*existing)
        observations = [(row["id"], finding) for row in rows for finding in row.get("heuristic_findings", ())]
        self.heuristic_empty.config(text="No behavioral sequence has reached a finding threshold." if not observations else "")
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

    def _on_workspace_change(self, event=None):
        selected = self.workspace.select()
        if selected == str(self.ai_view):
            self._update_ai_workspace(force=True)
        elif selected == str(self.overview_view):
            self._update_overview()


    def apply_theme(self):
        theme = self.config.get("theme", "dark")
        tokens = get_tokens(theme)
        apply_tk_theme(self.root, theme)
        self.root.configure(bg=tokens["background"])
        self.body.configure(bg=tokens["background"])
        self.header.configure(bg=tokens["navigation"])
        self.toolbar.configure(bg=tokens["surface"])
        self.sidebar.configure(bg=tokens["navigation"])
        for canvas in (getattr(self, "overview_scroll_canvas", None), getattr(self, "ai_scroll_canvas", None)):
            if canvas is not None:
                canvas.configure(bg=tokens["surface"])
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
        self.packet_details.tag_configure("section", foreground=tokens["accent"])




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
