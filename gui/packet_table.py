"""PacketTableMixin: owns packet table behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from core.parser import get_packet_metadata, get_payload_preview, matches_display_filter, packet_length
from core.explanations import PROTOCOL_EXPLANATIONS
from core.critical_info import packet_assessment

MAX_VISIBLE_PACKET_ROWS = 2000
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


class PacketTableMixin:

    def create_packet_table(self):
        title = tk.Label(self.left_panel, text="Captured Packets", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_section"], "bold"))
        title.pack(anchor="w", padx=15, pady=(15, 5))

        search_frame = tk.Frame(self.left_panel, bg=PANEL_BG)
        search_frame.pack(fill="x", padx=10)

        tk.Label(search_frame, text="Display filter", bg=PANEL_BG, fg="white").pack(side="left")
        self.search_entry = tk.Entry(search_frame, width=28)
        self.search_entry.pack(side="left", padx=(8, 5), fill="x", expand=True)
        self.search_entry.bind("<Return>", lambda event: self.apply_display_filter())
        self.search_entry.bind("<Escape>", lambda event: self.clear_display_filter())
        clear_button = tk.Button(search_frame, text="Clear", command=self.clear_display_filter)
        clear_button.pack(side="left", padx=(0, 8))
        self.display_protocol_var = tk.StringVar(value="ALL")
        self.display_protocol_combo = ttk.Combobox(
            search_frame,
            textvariable=self.display_protocol_var,
            state="readonly",
            width=10,
            values=["ALL", "TCP", "UDP", "DNS", "ARP", "ICMP", "ICMPv6", "Other"],
        )
        self.display_protocol_combo.pack(side="left")
        self.display_protocol_combo.bind("<<ComboboxSelected>>", lambda event: self.apply_display_filter())

        self.result_label = tk.Label(
            self.left_panel,
            text="No packets captured yet. Select an interface and click Start Capture.",
            bg=PANEL_BG,
            fg="#A0A0A0",
            anchor="w",
        )
        self.result_label.pack(fill="x", padx=15, pady=(4, 0))

        columns = ("#", "Time", "Source", "Destination", "Protocol", "Src Port", "Dst Port", "Length", "AI", "Assessment", "Activity")
        table_frame = tk.Frame(self.left_panel, bg=PANEL_BG)
        table_frame.pack(fill="both", expand=True, padx=10, pady=6)
        self.packet_table = ttk.Treeview(table_frame, columns=columns, show="headings")

        widths = {
            "#": 70,
            "Time": 120,
            "Source": 220,
            "Destination": 220,
            "Protocol": 90,
            "Src Port": 80,
            "Dst Port": 80,
            "Length": 80,
            "AI": 100,
            "Assessment": 160,
            "Activity": 240,
        }

        for col in columns:
            self.packet_table.heading(col, text=col, command=lambda c=col: self.sort_by_column(c))
            self.packet_table.column(col, width=widths[col], anchor="center")

        self.packet_table.tag_configure("TCP", background="#203864")
        self.packet_table.tag_configure("UDP", background="#2E5D34")
        self.packet_table.tag_configure("ICMP", background="#663300")
        self.packet_table.tag_configure("ICMPv6", background="#4C1D95")
        self.packet_table.tag_configure("DNS", background="#155E75")
        self.packet_table.tag_configure("ARP", background="#854D0E")
        self.packet_table.tag_configure("AI_SUSPICIOUS", foreground="#FBBF24")
        self.packet_table.tag_configure("AI_HIGH_RISK", foreground="#F87171")
        self.packet_table.tag_configure("OTHER", background="#444444")

        self.packet_table.bind("<<TreeviewSelect>>", self.show_packet_details)
        self.packet_table.bind("<Double-1>", self.show_packet_details)

        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.packet_table.yview)
        horizontal_scrollbar = ttk.Scrollbar(table_frame, orient="horizontal", command=self.packet_table.xview)
        self.packet_table.configure(yscrollcommand=scrollbar.set, xscrollcommand=horizontal_scrollbar.set)
        self.packet_table.grid(row=0, column=0, sticky="nsew")
        scrollbar.grid(row=0, column=1, sticky="ns")
        horizontal_scrollbar.grid(row=1, column=0, sticky="ew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

    def _insert_packet_row(self, row):
        values = self._row_values(row)
        visible = self.packet_table.get_children()
        if len(visible) >= MAX_VISIBLE_PACKET_ROWS:
            self.packet_table.delete(visible[0])
            visible = visible[1:]
        position = "end"
        if self.current_sort_col:
            new_value = self._sort_value(row, self.current_sort_col)
            for index, item in enumerate(visible):
                existing = self.packet_manager.get(item)
                if existing is None:
                    continue
                if (new_value < self._sort_value(existing, self.current_sort_col)) != self.current_sort_desc:
                    position = index
                    break
        self.packet_table.insert("", position, iid=str(row["id"]), values=values, tags=self._row_tags(row))
        if self.config.get("auto_scroll", True) and position == "end":
            self.packet_table.yview_moveto(1)
        self._update_result_label(min(len(visible) + 1, MAX_VISIBLE_PACKET_ROWS))

    def _row_values(self, row):
        protocol = row.get("protocol", "OTHER")
        activity = PROTOCOL_EXPLANATIONS.get(protocol, ("", "Protocol details available in the inspector."))[1]
        return (row["id"], row["timestamp"], row["src"], row["dst"], protocol,
                row["sport"], row["dport"], row["length"], self._ai_label(row), packet_assessment(row), activity)

    def _refresh_packet_table(self):
        pending = getattr(self, "_packet_table_refresh_after_id", None)
        on_done = None
        if pending is not None:
            self.root.after_cancel(pending)
            self._packet_table_refresh_after_id = None
            on_done = self._pending_table_refresh_done
            self._pending_table_refresh_done = None
        for _ in self._refresh_packet_table_steps():
            pass
        if on_done is not None:
            on_done()

    def _refresh_packet_table_steps(self):
        children = self.packet_table.get_children()
        if children:
            self.packet_table.delete(*children)

        rows = [row for row in self.packet_manager.records() if self._row_matches_display(row)]
        if self.current_sort_col:
            rows = sorted(
                rows,
                key=lambda row: self._sort_value(row, self.current_sort_col),
                reverse=self.current_sort_desc,
            )

        for index, row in enumerate(rows[-MAX_VISIBLE_PACKET_ROWS:]):
            self.packet_table.insert("", "end", iid=str(row["id"]), values=self._row_values(row), tags=self._row_tags(row))
            if index % 128 == 127:
                yield

        if self.config.get("auto_scroll", True):
            self.packet_table.yview_moveto(1)
        self._update_result_label(min(len(rows), MAX_VISIBLE_PACKET_ROWS))

    def _start_loaded_packet_table_refresh(self, on_done):
        """Populate imported rows in bounded Tk callbacks."""
        steps = self._refresh_packet_table_steps()
        source_id = self.capture_source_id
        self._pending_table_refresh_done = on_done

        def advance():
            self._packet_table_refresh_after_id = None
            if self._closing or self.capture_source_id != source_id:
                self._pending_table_refresh_done = None
                return
            deadline = time.perf_counter() + 0.015
            try:
                while time.perf_counter() < deadline:
                    next(steps)
            except StopIteration:
                self._pending_table_refresh_done = None
                on_done()
                return
            self._packet_table_refresh_after_id = self.root.after(5, advance)

        advance()

    @staticmethod
    def _ai_label(row):
        if row.get("ai_result") is None:
            return "Pending"
        result = row["ai_result"]
        if result.get("available"):
            return result.get("label", "Unavailable")
        if result.get("status") == "PREDICTION_FAILED":
            return "Failed"
        if result.get("status") == "UNSCORED":
            return "Unscored"
        return "Unavailable"

    def _row_tags(self, row):
        tags = [row.get("protocol", "OTHER")]
        label = self._ai_label(row)
        if label == "SUSPICIOUS":
            tags.append("AI_SUSPICIOUS")
        elif label == "HIGH RISK":
            tags.append("AI_HIGH_RISK")
        return tuple(tags)

    def _row_matches_display(self, row):
        protocol = self.display_protocol_var.get() if self.display_protocol_var is not None else "ALL"
        keyword = self.search_keyword.strip().lower()
        return matches_display_filter(row["packet"], row, protocol, keyword)

    def _update_result_label(self, visible_count=None):
        retained = len(self.packet_manager)
        visible_count = len(self._visible_records()) if visible_count is None else visible_count
        if not retained:
            text = "No packets captured yet. Select an interface and click Start Capture."
        elif not visible_count:
            text = "No packets match your current display filter."
        else:
            text = f"Showing {visible_count:,} recent matching packets of {retained:,} retained (table limit: {MAX_VISIBLE_PACKET_ROWS:,})"
        self.result_label.config(text=text)

    def _visible_records(self):
        return [row for row in self.packet_manager.records() if self._row_matches_display(row)]

    def apply_display_filter(self):
        self.search_keyword = self.search_entry.get().strip()
        self.display_filter = self.display_protocol_var.get()
        self._refresh_packet_table()
        status = f"Display filter: {self.display_filter}"
        if self.search_keyword:
            status += f" | Search: {self.search_keyword}"
        self.status.config(text=status)

    def clear_display_filter(self):
        self.search_entry.delete(0, "end")
        self.display_protocol_var.set("ALL")
        self.search_keyword = ""
        self.display_filter = "ALL"
        self._refresh_packet_table()
        self.status.config(text="Display filter cleared")

    def sort_by_column(self, column_name):
        if self.current_sort_col == column_name:
            self.current_sort_desc = not self.current_sort_desc
        else:
            self.current_sort_col = column_name
            self.current_sort_desc = False
        self._refresh_packet_table()

    def _sort_value(self, row, column_name):
        value = {
            "#": row["id"],
            "Time": row["timestamp"],
            "Source": row["src"],
            "Destination": row["dst"],
            "Protocol": row["protocol"],
            "Src Port": row["sport"],
            "Dst Port": row["dport"],
            "Length": row["length"],
            "AI": self._ai_label(row),
            "Assessment": packet_assessment(row),
            "Activity": PROTOCOL_EXPLANATIONS.get(row.get("protocol"), ("", ""))[1],
        }.get(column_name, "")

        if column_name in {"#", "Src Port", "Dst Port", "Length"}:
            try:
                return int(value)
            except (TypeError, ValueError):
                return 0

        return str(value).lower()

    def search_packets(self):
        self.apply_display_filter()
