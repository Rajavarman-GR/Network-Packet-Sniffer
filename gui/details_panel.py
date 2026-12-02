"""DetailsPanelMixin: owns details panel behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import scapy.all as scapy
from core.decoder import decode_packet
from core.explanations import explain_protocol
from gui.presentation import EMPTY_STATES, dashboard_model, decoder_view_model, investigation_groups, operation_label
from core.parser import get_packet_metadata, get_payload_preview, matches_display_filter, packet_length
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


class DetailsPanelMixin:

    def create_packet_details(self):
        title_row = tk.Frame(self.right_panel, bg=PANEL_BG)
        title_row.pack(fill="x", padx=15, pady=(15, 5))

        title = tk.Label(title_row, text="Packet Details", bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_section"], "bold"))
        title.pack(side="left")

        tk.Button(
            title_row,
            text="Decode Packet",
            command=self.open_packet_decoder,
            bg=PRIMARY,
            fg="white",
            relief="flat",
            font=(FONT_FAMILY, SIZES["font_small"]),
        ).pack(side="right")

        details_frame = tk.Frame(self.right_panel, bg=PANEL_BG)
        details_frame.pack(fill="both", expand=True, padx=15)
        self.packet_details = tk.Text(
            details_frame,
            bg=TABLE_BG,
            fg="white",
            insertbackground="white",
            relief="flat",
            wrap="word",
        )
        details_scrollbar = ttk.Scrollbar(details_frame, orient="vertical", command=self.packet_details.yview)
        self.packet_details.configure(yscrollcommand=details_scrollbar.set)
        self.packet_details.pack(side="left", fill="both", expand=True)
        details_scrollbar.pack(side="right", fill="y")

    def show_packet_details(self, event):
        selected = self.packet_table.selection()
        if not selected:
            return

        iid = selected[0]
        row = self.packet_manager.get(iid)
        if row is None:
            return
        packet = row["packet"]

        self.packet_details.delete("1.0", "end")
        details = [f"===== Packet #{row['id']} Summary ====="]
        ai_result = row.get("ai_result")
        ai_label = self._ai_label(row)
        details.extend([
            "===== AI ANALYSIS =====",
            f"Prediction: {ai_label}",
            f"Confidence: {self._format_confidence(ai_result.get('confidence') if ai_result else None)}",
            f"Risk Score: {self._format_value(ai_result.get('risk_score') if ai_result else None)}",
            f"Model: {(ai_result or {}).get('model_version') or ('Pending' if ai_result is None else 'No compatible model loaded.')}",
            "",
        ])
        details.append(f"Protocol : {row['protocol']}")
        details.append(f"Source : {row['src']}")
        details.append(f"Destination : {row['dst']}")
        details.append(f"Source Port : {row['sport']}")
        details.append(f"Destination Port : {row['dport']}")
        details.append(f"Length : {row['length']}")
        details.append(f"Timestamp : {row['timestamp']}\n")

        if packet.haslayer(scapy.Ether):
            eth = packet[scapy.Ether]
            details.extend(["===== Ethernet =====", f"Source MAC : {eth.src}", f"Destination MAC : {eth.dst}", ""])

        if packet.haslayer(scapy.IP):
            ip = packet[scapy.IP]
            details.extend(["===== IPv4 =====", f"Source IP : {ip.src}", f"Destination IP : {ip.dst}", f"TTL : {ip.ttl}", f"Protocol : {ip.proto}", f"Length : {ip.len}", ""])
        elif packet.haslayer(scapy.IPv6):
            ip = packet[scapy.IPv6]
            details.extend(["===== IPv6 =====", f"Source IP : {ip.src}", f"Destination IP : {ip.dst}", f"Hop Limit : {ip.hlim}", f"Length : {ip.plen}", ""])

        if packet.haslayer(scapy.TCP):
            tcp = packet[scapy.TCP]
            details.extend(["===== TCP =====", f"Source Port : {tcp.sport}", f"Destination Port : {tcp.dport}", f"Flags : {tcp.flags}", f"Sequence : {tcp.seq}", f"Acknowledgement : {tcp.ack}", ""])
        elif packet.haslayer(scapy.UDP):
            udp = packet[scapy.UDP]
            details.extend(["===== UDP =====", f"Source Port : {udp.sport}", f"Destination Port : {udp.dport}", ""])
        elif packet.haslayer(scapy.ICMP):
            icmp = packet[scapy.ICMP]
            details.extend(["===== ICMP =====", f"Type : {icmp.type}", f"Code : {icmp.code}", ""])
        elif packet.haslayer(scapy.ICMPv6EchoRequest) or packet.haslayer(scapy.ICMPv6EchoReply):
            details.extend(["===== ICMPv6 =====", "ICMPv6 message detected.", ""])

        payload = get_payload_preview(packet)
        if payload["present"]:
            details.extend(["===== Payload ====="])
            if payload["printable"]:
                details.extend(["ASCII / Text Payload", payload["text"]])
            else:
                details.append("Binary payload detected. Showing hexadecimal representation.")
            if payload["truncated"]:
                details.append("[Payload truncated to first 4096 bytes]")
            details.extend(["", "===== Hex =====", payload["hex"], ""])

        details.extend(["===== Packet Hex Dump =====", ""])
        original = getattr(packet, "original", None)
        if isinstance(original, (bytes, bytearray, memoryview)):
            packet_preview = bytes(original[:4096])
            packet_truncated = len(original) > 4096
        elif packet_length(packet) <= 4096:
            packet_preview = bytes(packet)
            packet_truncated = False
        else:
            packet_preview = None
            packet_truncated = True
        if packet_preview is None:
            details.append("[Packet hex omitted because the original bytes were unavailable for this large packet]")
        else:
            hexdump_output = scapy.hexdump(packet_preview, dump=True)
            details.append(hexdump_output if hexdump_output is not None else "")
        if packet_truncated:
            details.append("[Packet hex limited to the first 4096 bytes]")

        self.packet_details.insert("end", "\n".join(details))

    @staticmethod
    def _format_confidence(value):
        return "Unavailable" if value is None else f"{value:.2%}"

    @staticmethod
    def _format_value(value):
        return "Unavailable" if value is None else str(value)

    def open_packet_decoder(self):
        """Open a structured, layer-by-layer decode of the currently
        selected packet: every field of every protocol layer, a
        best-effort application-layer decode (HTTP / TLS SNI), and any
        payload security findings (cleartext credentials, embedded
        files, ...). This is deliberately a separate dialog from the
        flat Packet Details text pane - it is meant for close reading
        of one packet, not for scanning statistics."""

        selected = self.packet_table.selection()

        if not selected:
            messagebox.showinfo("Decode Packet", "Select a packet in the table first.")
            return

        row = self.packet_manager.get(selected[0])

        if row is None:
            return

        packet = row["packet"]

        try:
            decoded = decode_packet(packet)
        except Exception as exc:
            log_error("Packet decode failed: {}".format(type(exc).__name__))
            messagebox.showerror("Decode Packet", "Could not decode this packet ({})".format(type(exc).__name__))
            return

        dialog = tk.Toplevel(self.root)
        dialog.title(f"Decode Packet #{row['id']}")
        dialog.configure(bg=PANEL_BG)
        dialog.geometry("720x640")
        dialog.minsize(600, 500)
        dialog.transient(self.root)

        packet_meta = row.get("metadata", {})
        header = tk.Frame(dialog, bg=PANEL_BG)
        header.pack(fill="x", padx=12, pady=(10, 0))
        tk.Label(header, text="Packet #{}  ·  {}".format(row['id'], packet_meta.get("protocol", "Unknown")),
                 bg=PANEL_BG, fg="white", font=(FONT_FAMILY, SIZES["font_subtitle"], "bold")).pack(anchor="w")
        tk.Label(header, text="{}  →  {}    {}".format(packet_meta.get("src", "?"), packet_meta.get("dst", "?"), packet_meta.get("timestamp", "")),
                 bg=PANEL_BG, fg="#A0A0A0", font=(FONT_FAMILY, SIZES["font_small"])).pack(anchor="w", pady=(2, 0))

        mode_bar = tk.Frame(dialog, bg=PANEL_BG)
        mode_bar.pack(fill="x", padx=12, pady=(8, 0))
        tk.Label(mode_bar, text="View", bg=PANEL_BG, fg="white").pack(side="left")
        mode_var = tk.StringVar(value="Beginner")
        mode_combo = ttk.Combobox(mode_bar, textvariable=mode_var, values=("Beginner", "Analyst", "Technical / Raw"),
                                  state="readonly", width=18)
        mode_combo.pack(side="left", padx=8)

        notebook = ttk.Notebook(dialog)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        # ---- Beginner summary: facts are drawn from the structured decode ----
        summary_frame = tk.Frame(notebook, bg=PANEL_BG)
        notebook.add(summary_frame, text="Summary")
        beginner = decoder_view_model(decoded, "Beginner")["summary"]
        summary_text = tk.Text(summary_frame, bg=TABLE_BG, fg="white", wrap="word", relief="flat", padx=16, pady=14)
        summary_text.pack(fill="both", expand=True, padx=10, pady=10)
        summary_text.insert("end", "WHAT HAPPENED?\n{}\n\nPROTOCOL STACK\n{}\n\nWHY IT MATTERS\n{}\n\nINSPECT NEXT\n{}\n".format(
            beginner["what_happened"], "  →  ".join(beginner["protocol_stack"]) or "No decoded layers",
            beginner["why_it_matters"], beginner["inspect_next"]))
        summary_text.insert("end", "\nWHAT THESE PROTOCOLS DO\n")
        for name in beginner["protocol_stack"]:
            explanation = explain_protocol(name)
            summary_text.insert("end", "{}: {}\n".format(name, explanation["description"]))
        if beginner["findings"]:
            summary_text.insert("end", "\nHEURISTIC INDICATORS\nThese are evidence patterns, not confirmed threats.\n")
            for item in beginner["findings"]:
                summary_text.insert("end", "• {}\n".format(item))
        else:
            summary_text.insert("end", "\nSECURITY\nNo configured payload patterns were reported. This is not a guarantee of safety.\n")
        summary_text.configure(state="disabled")

        # ---- Technical layer-by-layer field dissection ----

        layers_frame = tk.Frame(notebook, bg=PANEL_BG)
        notebook.add(layers_frame, text="Layers")

        tree = ttk.Treeview(layers_frame, columns=("value",), show="tree headings")
        tree.heading("#0", text="Layer / Field")
        tree.heading("value", text="Value")
        tree.column("#0", width=220)
        tree.column("value", width=440)

        tree_scroll = ttk.Scrollbar(layers_frame, orient="vertical", command=tree.yview)
        tree_xscroll = ttk.Scrollbar(layers_frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=tree_scroll.set, xscrollcommand=tree_xscroll.set)
        tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")
        tree_xscroll.pack(side="bottom", fill="x")

        for layer in decoder_view_model(decoded, "Technical / Raw")["layers"]:
            layer_node = tree.insert("", "end", text=layer["name"], open=True)
            for field_name, field_value in layer["fields"]:
                tree.insert(layer_node, "end", text=field_name, values=(field_value,))


        # ---- Tab 2: application-layer decode (HTTP / TLS) ----

        app_frame = tk.Frame(notebook, bg=PANEL_BG)
        notebook.add(app_frame, text="Application Layer")

        app_text = tk.Text(app_frame, bg=TABLE_BG, fg="white", wrap="word", relief="flat")
        app_text.pack(fill="both", expand=True, padx=10, pady=10)

        application = decoder_view_model(decoded, "Analyst")["application"]

        if application is None:
            app_text.insert(
                "end",
                "No recognized application-layer protocol (HTTP/TLS) was found in this "
                "packet's payload. It may be a different protocol, encrypted application "
                "data, or a packet with no payload."
            )
        elif application["protocol"] == "HTTP":
            app_text.insert("end", f"HTTP {application['kind'].upper()}\n")
            app_text.insert("end", f"{application['start_line']}\n\n")
            app_text.insert("end", "Headers:\n")
            for key, value in application["headers"].items():
                app_text.insert("end", f"  {key}: {value}\n")
            if application["body_preview"]:
                app_text.insert("end", f"\nBody preview:\n{application['body_preview']}\n")
                if application["body_truncated"]:
                    app_text.insert("end", "[body truncated]\n")
        elif application["protocol"] == "TLS":
            app_text.insert("end", "TLS Record\n\n")
            app_text.insert("end", f"Content Type : {application.get('content_type', 'Unknown')}\n")
            app_text.insert("end", f"Version      : {application.get('version', 'Unknown')}\n")
            if "handshake_type" in application:
                app_text.insert("end", f"Handshake    : {application['handshake_type']}\n")
            if "server_name" in application:
                app_text.insert("end", f"Server Name (SNI) : {application['server_name']}\n")
            if application.get("record_truncated") or application.get("handshake_truncated"):
                app_text.insert("end", "Record/handshake is truncated in this packet.\n")
            if application.get("content_type") == "ApplicationData":
                app_text.insert("end", "TLS application data is encrypted; this decoder does not decrypt it.\n")
        elif application["protocol"] == "DNS":
            app_text.insert("end", "DNS {}\n".format(application["kind"].upper()))
            app_text.insert("end", "Transaction ID: {}\n".format(application["transaction_id"]))
            app_text.insert("end", "NXDOMAIN: {}\n".format(application["nxdomain"]))
            for question in application["questions"]:
                app_text.insert("end", "Question: {} ({})\n".format(question["name"], question["type"]))
            for answer in application["answers"]:
                app_text.insert("end", "Answer: {} {} {}\n".format(answer["name"], answer["type"], answer["data"]))
        elif application["protocol"] == "FTP":
            app_text.insert("end", "FTP {}\n".format(application["kind"].title()))
            if application["kind"] == "command":
                app_text.insert("end", "Command: {}\nArgument: {}\n".format(application["command"], application["argument"]))
            else:
                app_text.insert("end", "Response: {} {}\n".format(application["code"], application["message"]))
        elif application["protocol"] in {"ICMP", "ICMPv6"}:
            app_text.insert("end", "{}: {}\nType: {} ({})\nCode: {}\n".format(
                application["protocol"], application.get("type_name", "Message"),
                application.get("type", ""), application.get("type_name", "Unknown"),
                application.get("code", ""),
            ))
            if "identifier" in application:
                app_text.insert("end", "Identifier: {}\nSequence: {}\n".format(application["identifier"], application["sequence"]))

        payload_view = decoded["payload"]
        if payload_view["present"]:
            app_text.insert("end", "\nPayload preview ({} bytes{}):\n".format(
                payload_view["length"], ", truncated" if payload_view["truncated"] else "",
            ))
            app_text.insert("end", "ASCII: {}\nHex: {}\n".format(payload_view["ascii"], payload_view["hex"]))
        elif application is None:
            app_text.insert("end", "\nNo payload is available for packet-level decoding.")

        app_text.configure(state="disabled")

        raw_frame = tk.Frame(notebook, bg=PANEL_BG)
        notebook.add(raw_frame, text="Payload / Raw")
        raw_text = tk.Text(raw_frame, bg=TABLE_BG, fg="white", wrap="none", relief="flat")
        raw_y = ttk.Scrollbar(raw_frame, orient="vertical", command=raw_text.yview)
        raw_x = ttk.Scrollbar(raw_frame, orient="horizontal", command=raw_text.xview)
        raw_text.configure(yscrollcommand=raw_y.set, xscrollcommand=raw_x.set)
        raw_text.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=(10, 0))
        raw_y.grid(row=0, column=1, sticky="ns", pady=(10, 0))
        raw_x.grid(row=1, column=0, sticky="ew", padx=(10, 0))
        raw_frame.grid_rowconfigure(0, weight=1)
        raw_frame.grid_columnconfigure(0, weight=1)
        payload_view = decoded["payload"]
        if payload_view["present"]:
            raw_text.insert("end", "Payload length: {} bytes{}\n\nASCII\n{}\n\nHEX\n{}\n".format(
                payload_view["length"], " (truncated preview)" if payload_view["truncated"] else "",
                payload_view["ascii"], payload_view["hex"]))
        else:
            raw_text.insert("end", "No Raw payload layer was available in this packet.")
        raw_text.configure(state="disabled")

        # ---- Tab 3: payload security findings ----

        security_frame = tk.Frame(notebook, bg=PANEL_BG)
        notebook.add(security_frame, text="Security Findings")

        tk.Label(
            security_frame,
            text="Heuristic indicators only. Findings are not malware verdicts, attack confirmation, or AI predictions.",
            bg=PANEL_BG, fg="#A0A0A0", wraplength=650, justify="left",
        ).pack(anchor="w", padx=15, pady=(15, 5))

        findings = decoded["security_findings"]

        if not findings:
            tk.Label(
                security_frame,
                text="No cleartext-credential or embedded-file patterns were detected in this payload.",
                bg=PANEL_BG, fg="#A0A0A0", wraplength=650, justify="left",
            ).pack(anchor="w", padx=15, pady=15)
        else:
            for finding in findings:
                tk.Label(
                    security_frame,
                    text=f"\u26a0 {finding}",
                    bg=PANEL_BG, fg=ERROR, wraplength=650, justify="left", anchor="w",
                    font=(FONT_FAMILY, SIZES["font_body"], "bold"),
                ).pack(anchor="w", padx=15, pady=(10, 2))

        def select_mode(event=None):
            target = {"Beginner": 0, "Analyst": 2, "Technical / Raw": 1}.get(mode_var.get(), 0)
            notebook.select(target)

        mode_combo.bind("<<ComboboxSelected>>", select_mode)
        notebook.select(0)
        apply_tk_theme(dialog, self.config.get("theme", "dark"))
