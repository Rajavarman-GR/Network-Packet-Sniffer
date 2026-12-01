import queue
import uuid
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import scapy.all as scapy

from ai.detector import ThreatDetector
from ai.feature_extractor import extract_features
from ai.flow_tracker import FlowTracker
from core.decoder import decode_packet
from core.explanations import explain_protocol
from gui.presentation import EMPTY_STATES, dashboard_model, decoder_view_model, investigation_groups, operation_label
from core.filter_engine import build_bpf_filter
from core.investigation import InvestigationEngine
from core.interfaces import get_network_interfaces, resolve_scapy_interface
from core.packet_manager import PacketManager
from core.pcap import iter_pcap_batches
from core.parser import get_packet_metadata, get_payload_preview, matches_display_filter, packet_length
from core.sniffer import PacketSniffer
from core.worker_queue import put_until_stopped
from gui.settings_dialog import SettingsDialog
from utils.config import load_config
from utils.logger import log_error, log_warning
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
from utils.validator import (
    validate_export_filename,
    validate_interface,
    validate_protocol,
)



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

        self.workspace = ttk.Notebook(self.body)
        self.workspace.pack(fill="both", expand=True)
        self.overview_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.packet_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.flows_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.investigation_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.analysis_stats_view = tk.Frame(self.workspace, bg=PANEL_BG)
        self.workspace.add(self.overview_view, text="Overview")
        self.workspace.add(self.packet_view, text="Packets")
        self.workspace.add(self.flows_view, text="Flows")
        self.workspace.add(self.investigation_view, text="Investigation")
        self.workspace.add(self.analysis_stats_view, text="Statistics")

        self.left_panel = tk.Frame(self.packet_view, bg=PANEL_BG)
        self.left_panel.pack(side="left", fill="both", expand=True)

        self.right_panel = tk.Frame(self.packet_view, bg=PANEL_BG, width=320)
        self.right_panel.pack(side="right", fill="y", padx=(10, 0))
        self.right_panel.pack_propagate(False)

        self.create_overview()
        self.create_packet_table()
        self.create_packet_details()
        self.create_statistics()
        self.create_investigation_views()





















    def apply_theme(self):
        theme = self.config.get("theme", "dark")
        tokens = get_tokens(theme)
        apply_tk_theme(self.root, theme)
        self.root.configure(bg=tokens["background"])
        self.body.configure(bg=tokens["background"])
        self.header.configure(bg=tokens["navigation"])
        self.toolbar.configure(bg=tokens["surface"])
        for child in self.header.winfo_children():
            if child is self.capture_state_badge:
                continue
            try:
                child.configure(background=tokens["navigation"], foreground=tokens["text"])
            except tk.TclError:
                pass
        for name in ("TCP", "UDP", "ICMP", "ICMPv6", "DNS", "ARP", "OTHER"):
            try:
                self.packet_table.tag_configure(name, background=tokens["table"], foreground=tokens["text"])
            except tk.TclError:
                pass
        self.packet_table.tag_configure("AI_SUSPICIOUS", foreground=tokens["warning"])
        self.packet_table.tag_configure("AI_HIGH_RISK", foreground=tokens["danger"])





























    # --------------------------------------------------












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
