"""Educational network packet analyzer for Prodigy Infotech Task 05.

The application provides two operating modes:
- Version 1: a basic packet analyzer with a compact table view.
- Version 2: an advanced analyzer with packet details, statistics, search,
  filtering, and CSV export.

The tool is intentionally designed for authorized, educational use only.
"""

from __future__ import annotations

import csv
import datetime as dt
import os
import queue
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from scapy.all import ICMP, IP, Raw, TCP, UDP, sniff  # type: ignore
    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR: Exception | None = None
except Exception as exc:  # pragma: no cover - import guard for user systems
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = exc
    sniff = None  # type: ignore[assignment]
    IP = TCP = UDP = ICMP = Raw = None  # type: ignore[assignment]


APP_TITLE = "Network Packet Analyzer"
DISCLAIMER_TEXT = (
    "This tool is intended solely for educational and authorized network analysis "
    "purposes. Capture and analyze network traffic only on systems and networks "
    "you own or have explicit permission to monitor."
)
BASIC_MODE = "version1"
ADVANCED_MODE = "version2"
BASE_DIR = Path(__file__).resolve().parent
EXPORT_DIR = BASE_DIR / "exports"

DARK_BG = "#0f172a"
PANEL_BG = "#111827"
CARD_BG = "#1f2937"
CARD_ALT_BG = "#0b1120"
BORDER_COLOR = "#334155"
TEXT_COLOR = "#e5e7eb"
MUTED_TEXT = "#94a3b8"
ACCENT = "#38bdf8"
SUCCESS = "#22c55e"
WARNING = "#f59e0b"
DANGER = "#ef4444"
INFO_BG = "#172554"
DETAIL_LABEL = "#cbd5e1"
TREE_SELECTION = "#1d4ed8"
TREE_ODD = "#111827"
TREE_EVEN = "#0b1120"


@dataclass(slots=True)
class PacketRecord:
    """Normalized packet information shown in the GUI and CSV export."""

    number: int
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    length: int
    source_port: str = "-"
    destination_port: str = "-"
    payload_preview: str = "-"

    def table_values(self, mode: str) -> tuple[str, ...]:
        """Return values formatted for the current table mode."""

        if mode == ADVANCED_MODE:
            return (
                str(self.number),
                self.timestamp,
                self.source_ip,
                self.destination_ip,
                self.protocol,
                str(self.length),
            )

        return (
            str(self.number),
            self.source_ip,
            self.destination_ip,
            self.protocol,
            str(self.length),
        )

    def csv_row(self) -> list[str]:
        """Return a CSV-compatible row for export."""

        return [
            str(self.number),
            self.timestamp,
            self.source_ip,
            self.destination_ip,
            self.protocol,
            str(self.length),
            self.source_port,
            self.destination_port,
        ]


class NetworkPacketAnalyzerApp:
    """Tkinter desktop application for ethical packet capture demonstrations."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"{APP_TITLE} - Prodigy Infotech")
        self.root.geometry("1360x920")
        self.root.minsize(1180, 800)
        self.root.configure(background=DARK_BG)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.capture_active = False
        self.capture_thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.packet_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self.all_packets: list[PacketRecord] = []
        self.filtered_packets: list[PacketRecord] = []
        self.packet_index = 0
        self.current_mode = BASIC_MODE
        self.capture_acknowledged = False

        self.total_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0

        self.search_var = tk.StringVar()
        self.search_field_var = tk.StringVar(value="Source IP")
        self.current_mode_var = tk.StringVar(value="Current Mode: Version 1")
        self.capture_status_var = tk.StringVar(value="Capture Status: Stopped")
        self.packet_count_var = tk.StringVar(value="Packets Captured: 0")
        self.notice_var = tk.StringVar(value=DISCLAIMER_TEXT)
        self.search_help_var = tk.StringVar(
            value="Search is available in Version 2 and updates instantly as you type."
        )

        self.detail_vars = {
            "number": tk.StringVar(value="-"),
            "timestamp": tk.StringVar(value="-"),
            "source_ip": tk.StringVar(value="-"),
            "destination_ip": tk.StringVar(value="-"),
            "protocol": tk.StringVar(value="-"),
            "source_port": tk.StringVar(value="-"),
            "destination_port": tk.StringVar(value="-"),
            "length": tk.StringVar(value="-"),
            "payload_preview": tk.StringVar(value="-"),
        }
        self.detail_widgets: dict[str, tuple[tk.Widget, tk.Widget]] = {}
        self.payload_widgets: tuple[tk.Widget, tk.Widget] | None = None

        self._build_style()
        self._build_layout()
        self._bind_events()
        self._configure_mode_ui()
        self.root.after(150, self._show_startup_disclaimer)
        self.root.after(100, self._poll_queue)

    def _build_style(self) -> None:
        """Configure ttk styling for the dark cybersecurity theme."""

        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("Dark.TFrame", background=DARK_BG)
        style.configure("Panel.TFrame", background=PANEL_BG)
        style.configure("Card.TFrame", background=CARD_BG)
        style.configure("CardAlt.TFrame", background=CARD_ALT_BG)
        style.configure("Dark.TLabel", background=DARK_BG, foreground=TEXT_COLOR, font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=DARK_BG, foreground=TEXT_COLOR, font=("Segoe UI", 26, "bold"))
        style.configure("Subtitle.TLabel", background=DARK_BG, foreground=MUTED_TEXT, font=("Segoe UI", 10))
        style.configure("Section.TLabel", background=PANEL_BG, foreground=TEXT_COLOR, font=("Segoe UI", 11, "bold"))
        style.configure("Info.TLabel", background=INFO_BG, foreground=TEXT_COLOR, font=("Segoe UI", 10))
        style.configure(
            "Dark.TButton",
            background=CARD_BG,
            foreground=TEXT_COLOR,
            borderwidth=0,
            focusthickness=0,
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Dark.TButton",
            background=[("active", BORDER_COLOR), ("pressed", ACCENT)],
            foreground=[("disabled", "#64748b")],
        )
        style.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="#00111f",
            borderwidth=0,
            focusthickness=0,
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Accent.TButton",
            background=[("active", "#7dd3fc"), ("pressed", "#0ea5e9")],
        )
        style.configure(
            "Danger.TButton",
            background=DANGER,
            foreground="#ffffff",
            borderwidth=0,
            focusthickness=0,
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Danger.TButton",
            background=[("active", "#f87171"), ("pressed", "#dc2626")],
        )
        style.configure(
            "Success.TButton",
            background=SUCCESS,
            foreground="#03130b",
            borderwidth=0,
            focusthickness=0,
            padding=(16, 8),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "Success.TButton",
            background=[("active", "#86efac"), ("pressed", "#16a34a")],
        )
        style.configure(
            "Treeview",
            background=CARD_ALT_BG,
            fieldbackground=CARD_ALT_BG,
            foreground=TEXT_COLOR,
            rowheight=28,
            bordercolor=BORDER_COLOR,
            borderwidth=0,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=CARD_BG,
            foreground=TEXT_COLOR,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.map(
            "Treeview",
            background=[("selected", TREE_SELECTION)],
            foreground=[("selected", "#ffffff")],
        )
        style.configure("TCombobox", fieldbackground=CARD_ALT_BG, background=CARD_ALT_BG, foreground=TEXT_COLOR)

        self.root.option_add("*Font", "Segoe UI 10")
        self.root.option_add("*TCombobox*Listbox*Background", CARD_ALT_BG)
        self.root.option_add("*TCombobox*Listbox*Foreground", TEXT_COLOR)
        self.root.option_add("*TCombobox*Listbox*SelectBackground", ACCENT)
        self.root.option_add("*TCombobox*Listbox*SelectForeground", "#00111f")

    def _build_layout(self) -> None:
        """Create the header, controls, table, details, and statistics panels."""

        self.main_container = ttk.Frame(self.root, style="Dark.TFrame")
        self.main_container.pack(fill="both", expand=True)
        self.main_container.columnconfigure(0, weight=1)
        self.main_container.rowconfigure(2, weight=1)

        header_frame = ttk.Frame(self.main_container, style="Dark.TFrame")
        header_frame.grid(row=0, column=0, sticky="ew", padx=20, pady=(18, 10))
        header_frame.columnconfigure(0, weight=1)

        title_label = ttk.Label(header_frame, text=APP_TITLE, style="Title.TLabel")
        title_label.grid(row=0, column=0, sticky="w")

        subtitle_label = ttk.Label(
            header_frame,
            text="Ethical, educational packet analysis with real-time capture, filtering, and export",
            style="Subtitle.TLabel",
        )
        subtitle_label.grid(row=1, column=0, sticky="w", pady=(4, 0))

        current_mode_label = ttk.Label(
            header_frame,
            textvariable=self.current_mode_var,
            style="Subtitle.TLabel",
        )
        current_mode_label.grid(row=0, column=1, sticky="e")

        notice_frame = ttk.Frame(self.main_container, style="Panel.TFrame")
        notice_frame.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 12))
        notice_frame.columnconfigure(0, weight=1)

        notice_label = ttk.Label(
            notice_frame,
            textvariable=self.notice_var,
            style="Info.TLabel",
            wraplength=1280,
            justify="left",
            padding=12,
        )
        notice_label.grid(row=0, column=0, sticky="ew")

        mode_frame = ttk.Frame(self.main_container, style="Dark.TFrame")
        mode_frame.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 12))
        mode_frame.columnconfigure(0, weight=1)

        mode_buttons = ttk.Frame(mode_frame, style="Dark.TFrame")
        mode_buttons.grid(row=0, column=0, sticky="w")

        self.basic_mode_button = ttk.Button(
            mode_buttons,
            text="Version 1 - Basic Analyzer",
            command=lambda: self.set_mode(BASIC_MODE),
            style="Accent.TButton",
        )
        self.basic_mode_button.grid(row=0, column=0, padx=(0, 10))

        self.advanced_mode_button = ttk.Button(
            mode_buttons,
            text="Version 2 - Advanced Analyzer",
            command=lambda: self.set_mode(ADVANCED_MODE),
            style="Dark.TButton",
        )
        self.advanced_mode_button.grid(row=0, column=1)

        self.status_frame = ttk.Frame(mode_frame, style="Dark.TFrame")
        self.status_frame.grid(row=0, column=1, sticky="e")

        self.capture_status_label = ttk.Label(self.status_frame, textvariable=self.capture_status_var, style="Subtitle.TLabel")
        self.capture_status_label.grid(row=0, column=0, padx=(0, 18))
        self.packet_count_label = ttk.Label(self.status_frame, textvariable=self.packet_count_var, style="Subtitle.TLabel")
        self.packet_count_label.grid(row=0, column=1)

        control_frame = ttk.Frame(self.main_container, style="Dark.TFrame")
        control_frame.grid(row=3, column=0, sticky="ew", padx=20, pady=(0, 12))
        control_frame.columnconfigure(0, weight=1)

        buttons_frame = ttk.Frame(control_frame, style="Dark.TFrame")
        buttons_frame.grid(row=0, column=0, sticky="w")

        self.start_button = ttk.Button(buttons_frame, text="Start Capture", command=self.start_capture, style="Success.TButton")
        self.start_button.grid(row=0, column=0, padx=(0, 10))
        self.stop_button = ttk.Button(buttons_frame, text="Stop Capture", command=self.stop_capture, style="Danger.TButton")
        self.stop_button.grid(row=0, column=1, padx=(0, 10))
        self.clear_button = ttk.Button(buttons_frame, text="Clear Packets", command=self.clear_packets, style="Dark.TButton")
        self.clear_button.grid(row=0, column=2, padx=(0, 10))
        self.export_button = ttk.Button(buttons_frame, text="Export CSV", command=self.export_csv, style="Accent.TButton")
        self.export_button.grid(row=0, column=3)

        self.search_frame = ttk.Frame(self.main_container, style="Panel.TFrame")
        self.search_frame.grid(row=4, column=0, sticky="ew", padx=20, pady=(0, 12))
        self.search_frame.columnconfigure(1, weight=1)

        search_label = ttk.Label(self.search_frame, text="Search & Filter", style="Section.TLabel")
        search_label.grid(row=0, column=0, columnspan=3, sticky="w", padx=12, pady=(10, 8))

        criteria_label = ttk.Label(self.search_frame, text="Search by:", style="Subtitle.TLabel")
        criteria_label.grid(row=1, column=0, sticky="w", padx=12, pady=(0, 10))

        self.search_field = ttk.Combobox(
            self.search_frame,
            textvariable=self.search_field_var,
            state="readonly",
            values=("Source IP", "Destination IP", "Protocol"),
            width=18,
        )
        self.search_field.grid(row=1, column=1, sticky="w", padx=(0, 10), pady=(0, 10))
        self.search_field.bind("<<ComboboxSelected>>", lambda _event: self._refresh_table())

        self.search_entry = tk.Entry(
            self.search_frame,
            textvariable=self.search_var,
            bg=CARD_ALT_BG,
            fg=TEXT_COLOR,
            insertbackground=TEXT_COLOR,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
            highlightcolor=ACCENT,
            font=("Segoe UI", 10),
        )
        self.search_entry.grid(row=1, column=2, sticky="ew", padx=(0, 12), pady=(0, 10))

        search_hint = ttk.Label(self.search_frame, textvariable=self.search_help_var, style="Subtitle.TLabel")
        search_hint.grid(row=2, column=0, columnspan=3, sticky="w", padx=12, pady=(0, 12))

        self.table_frame = ttk.Frame(self.main_container, style="Panel.TFrame")
        self.table_frame.grid(row=5, column=0, sticky="nsew", padx=20, pady=(0, 12))
        self.table_frame.rowconfigure(1, weight=1)
        self.table_frame.columnconfigure(0, weight=1)

        table_header = ttk.Label(self.table_frame, text="Packet Table", style="Section.TLabel")
        table_header.grid(row=0, column=0, sticky="w", padx=12, pady=(10, 8))

        tree_container = ttk.Frame(self.table_frame, style="Panel.TFrame")
        tree_container.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
        tree_container.rowconfigure(0, weight=1)
        tree_container.columnconfigure(0, weight=1)

        self.packet_tree = ttk.Treeview(tree_container, show="headings", selectmode="browse")
        self.packet_tree.grid(row=0, column=0, sticky="nsew")
        tree_scrollbar = ttk.Scrollbar(tree_container, orient="vertical", command=self.packet_tree.yview)
        tree_scrollbar.grid(row=0, column=1, sticky="ns")
        self.packet_tree.configure(yscrollcommand=tree_scrollbar.set)

        self.details_frame = ttk.Frame(self.main_container, style="Panel.TFrame")
        self.details_frame.grid(row=6, column=0, sticky="ew", padx=20, pady=(0, 12))
        self.details_frame.columnconfigure(1, weight=1)

        details_header = ttk.Label(self.details_frame, text="Packet Details Panel", style="Section.TLabel")
        details_header.grid(row=0, column=0, columnspan=4, sticky="w", padx=12, pady=(10, 8))

        self._create_detail_field("Packet Number", "number", 1, 0)
        self._create_detail_field("Timestamp", "timestamp", 1, 2)
        self._create_detail_field("Source IP", "source_ip", 2, 0)
        self._create_detail_field("Destination IP", "destination_ip", 2, 2)
        self._create_detail_field("Protocol", "protocol", 3, 0)
        self._create_detail_field("Source Port", "source_port", 3, 2)
        self._create_detail_field("Destination Port", "destination_port", 4, 0)
        self._create_detail_field("Packet Length", "length", 4, 2)

        payload_label = ttk.Label(self.details_frame, text="Payload Preview", style="Subtitle.TLabel")
        payload_label.grid(row=5, column=0, sticky="nw", padx=12, pady=(0, 6))
        self.payload_preview = tk.Text(
            self.details_frame,
            height=4,
            wrap="word",
            bg=CARD_ALT_BG,
            fg=TEXT_COLOR,
            insertbackground=TEXT_COLOR,
            relief="flat",
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
            font=("Consolas", 10),
        )
        self.payload_preview.grid(row=5, column=1, columnspan=3, sticky="ew", padx=(0, 12), pady=(0, 12))
        self.payload_preview.configure(state="disabled")
        self.payload_widgets = (payload_label, self.payload_preview)

        self.statistics_frame = ttk.Frame(self.main_container, style="Panel.TFrame")
        self.statistics_frame.grid(row=7, column=0, sticky="ew", padx=20, pady=(0, 18))
        self.statistics_frame.columnconfigure((0, 1, 2, 3), weight=1)

        stats_header = ttk.Label(self.statistics_frame, text="Statistics Panel", style="Section.TLabel")
        stats_header.grid(row=0, column=0, columnspan=4, sticky="w", padx=12, pady=(10, 8))

        self.total_packets_var = tk.StringVar(value="0")
        self.tcp_packets_var = tk.StringVar(value="0")
        self.udp_packets_var = tk.StringVar(value="0")
        self.icmp_packets_var = tk.StringVar(value="0")

        self._create_stat_card("Total Packets", self.total_packets_var, 1, 0, ACCENT)
        self._create_stat_card("TCP Packets", self.tcp_packets_var, 1, 1, SUCCESS)
        self._create_stat_card("UDP Packets", self.udp_packets_var, 1, 2, WARNING)
        self._create_stat_card("ICMP Packets", self.icmp_packets_var, 1, 3, DANGER)

        self._populate_packet_tree()
        self._update_mode_sensitive_panels()

    def _create_detail_field(self, label_text: str, variable_name: str, row: int, column: int) -> None:
        """Create a labeled detail row for the packet information panel."""

        label = ttk.Label(self.details_frame, text=label_text, style="Subtitle.TLabel")
        label.grid(row=row, column=column, sticky="w", padx=12, pady=(0, 6))

        value = ttk.Label(
            self.details_frame,
            textvariable=self.detail_vars[variable_name],
            background=CARD_ALT_BG,
            foreground=TEXT_COLOR,
            padding=6,
            anchor="w",
        )
        value.grid(row=row, column=column + 1, sticky="ew", padx=(0, 12), pady=(0, 6))
        self.detail_widgets[variable_name] = (label, value)

    def _create_stat_card(self, title: str, variable: tk.StringVar, row: int, column: int, accent_color: str) -> None:
        """Create a compact statistics card for the live counters."""

        card = ttk.Frame(self.statistics_frame, style="Card.TFrame")
        card.grid(row=row, column=column, sticky="ew", padx=12, pady=(0, 12))
        card.columnconfigure(0, weight=1)

        title_label = tk.Label(
            card,
            text=title,
            bg=CARD_BG,
            fg=MUTED_TEXT,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            padx=12,
            pady=8,
        )
        title_label.grid(row=0, column=0, sticky="ew")

        value_label = tk.Label(
            card,
            textvariable=variable,
            bg=CARD_BG,
            fg=accent_color,
            font=("Segoe UI", 22, "bold"),
            anchor="w",
            padx=12,
            pady=8,
        )
        value_label.grid(row=1, column=0, sticky="ew")

    def _bind_events(self) -> None:
        """Bind UI callbacks that must react to live updates."""

        self.packet_tree.bind("<<TreeviewSelect>>", self._on_packet_selected)
        self.search_var.trace_add("write", lambda *_args: self._refresh_table())
        self.search_field_var.trace_add("write", lambda *_args: self._refresh_table())

    def _show_startup_disclaimer(self) -> None:
        """Show the ethical use disclaimer when the application starts."""

        messagebox.showinfo("Authorized Use Only", DISCLAIMER_TEXT)

    def set_mode(self, mode: str) -> None:
        """Switch between Version 1 and Version 2 without restarting the app."""

        if mode not in {BASIC_MODE, ADVANCED_MODE}:
            return

        self.current_mode = mode
        self.current_mode_var.set(
            "Current Mode: Version 1" if mode == BASIC_MODE else "Current Mode: Version 2"
        )
        self._configure_mode_ui()
        self._refresh_table()
        self._update_selected_packet(None)
        self._update_mode_sensitive_panels()

    def _configure_mode_ui(self) -> None:
        """Adjust visible controls and table columns based on the selected mode."""

        if self.current_mode == BASIC_MODE:
            self.basic_mode_button.configure(style="Accent.TButton")
            self.advanced_mode_button.configure(style="Dark.TButton")
            self.search_frame.grid_remove()
            self.statistics_frame.grid_remove()
            columns = ("No", "Source IP", "Destination IP", "Protocol", "Length")
        else:
            self.basic_mode_button.configure(style="Dark.TButton")
            self.advanced_mode_button.configure(style="Accent.TButton")
            self.search_frame.grid()
            self.statistics_frame.grid()
            columns = ("No", "Time", "Source IP", "Destination IP", "Protocol", "Length")

        self.packet_tree.configure(columns=columns)
        for column in columns:
            self.packet_tree.heading(column, text=column)
            self.packet_tree.column(column, width=self._column_width(column), anchor="w", stretch=True)

    def _column_width(self, column: str) -> int:
        """Return a sensible width for each table column."""

        widths = {
            "No": 70,
            "Time": 180,
            "Source IP": 170,
            "Destination IP": 170,
            "Protocol": 100,
            "Length": 90,
        }
        return widths[column]

    def _update_mode_sensitive_panels(self) -> None:
        """Update panel visibility and helper text for the active version."""

        if self.current_mode == BASIC_MODE:
            self.search_help_var.set("Search and live statistics are hidden in Version 1.")
            self._set_detail_visibility(advanced=False)
        else:
            self.search_help_var.set("Search by Source IP, Destination IP, or Protocol. Results update instantly.")
            self._set_detail_visibility(advanced=True)

    def _set_detail_visibility(self, advanced: bool) -> None:
        """Show only the fields allowed for the selected version."""

        visible_fields = {"number", "source_ip", "destination_ip", "protocol", "length"}
        if advanced:
            visible_fields.update({"timestamp", "source_port", "destination_port", "payload_preview"})

        for field_name, widgets in self.detail_widgets.items():
            if field_name in visible_fields:
                widgets[0].grid()
                widgets[1].grid()
            else:
                widgets[0].grid_remove()
                widgets[1].grid_remove()

        if self.payload_widgets is None:
            return

        payload_label, payload_box = self.payload_widgets
        if advanced:
            payload_label.grid()
            payload_box.grid()
        else:
            payload_label.grid_remove()
            payload_box.grid_remove()

    def _packet_matches_search(self, packet: PacketRecord) -> bool:
        """Return True when the packet matches the active Version 2 filter."""

        if self.current_mode != ADVANCED_MODE:
            return True

        query = self.search_var.get().strip().lower()
        if not query:
            return True

        field_name = self.search_field_var.get()
        field_map = {
            "Source IP": packet.source_ip,
            "Destination IP": packet.destination_ip,
            "Protocol": packet.protocol,
        }
        return query in field_map[field_name].lower()

    def _refresh_table(self) -> None:
        """Rebuild the table from the current packet list and filter settings."""

        if self.current_mode == BASIC_MODE:
            self.filtered_packets = list(self.all_packets)
        else:
            self.filtered_packets = [packet for packet in self.all_packets if self._packet_matches_search(packet)]

        self.packet_tree.delete(*self.packet_tree.get_children())
        for packet in self.filtered_packets:
            values = packet.table_values(self.current_mode)
            tags = ("even",) if packet.number % 2 == 0 else ("odd",)
            self.packet_tree.insert("", "end", iid=str(packet.number), values=values, tags=tags)

        self.packet_tree.tag_configure("odd", background=TREE_ODD)
        self.packet_tree.tag_configure("even", background=TREE_EVEN)

    def start_capture(self) -> None:
        """Start packet capture after acknowledging the ethical use notice."""

        if not SCAPY_AVAILABLE or sniff is None:
            self._show_scapy_error()
            return

        if self.capture_active:
            messagebox.showinfo("Capture Already Running", "Packet capture is already active.")
            return

        acknowledged = messagebox.askyesno(
            "Authorization Required",
            f"{DISCLAIMER_TEXT}\n\nDo you confirm that you have authorization to monitor this network?",
        )
        if not acknowledged:
            return

        self.capture_acknowledged = True
        self.stop_event.clear()
        self.capture_active = True
        self.capture_status_var.set("Capture Status: Running")
        self.capture_thread = threading.Thread(target=self._capture_worker, daemon=True)
        self.capture_thread.start()

    def _show_scapy_error(self) -> None:
        """Explain why packet capture is unavailable on the current system."""

        if SCAPY_IMPORT_ERROR is None:
            detail = (
                "Scapy is not available in the current Python environment. Install the project requirements first."
            )
        else:
            detail = (
                "Scapy could not be imported. Install scapy and ensure Npcap is present on Windows.\n\n"
                f"Details: {SCAPY_IMPORT_ERROR}"
            )
        messagebox.showerror("Packet Capture Unavailable", detail)

    def _capture_worker(self) -> None:
        """Capture packets in a background thread and push them into a queue."""

        try:
            while not self.stop_event.is_set():
                sniff(  # type: ignore[misc]
                    store=False,
                    prn=self._handle_scapy_packet,
                    timeout=1,
                    lfilter=lambda packet: IP is not None and IP in packet,
                )
        except PermissionError as exc:
            self.packet_queue.put(("error", f"Permission denied while capturing packets: {exc}"))
        except OSError as exc:
            self.packet_queue.put(("error", self._format_capture_error(exc)))
        except Exception as exc:  # pragma: no cover - runtime safety net
            self.packet_queue.put(("error", f"Packet capture failed unexpectedly: {exc}"))
        finally:
            self.packet_queue.put(("status", "stopped"))

    def _format_capture_error(self, exc: OSError) -> str:
        """Translate common capture failures into user-friendly messages."""

        message = str(exc).lower()
        if "winpcap" in message or "npcap" in message or "packet.dll" in message:
            return (
                "Packet capture requires Npcap on Windows. Install Npcap in compatible mode and run the app with"
                " administrator privileges.\n\n"
                f"Details: {exc}"
            )
        if "permission" in message or "access is denied" in message:
            return (
                "Administrator privileges are required for live packet capture on most Windows systems.\n\n"
                f"Details: {exc}"
            )
        return f"Unable to start packet capture: {exc}"

    def _handle_scapy_packet(self, packet: object) -> None:
        """Convert a Scapy packet into a safe PacketRecord and queue it."""

        try:
            record = self._packet_to_record(packet)
        except Exception:
            return
        self.packet_queue.put(("packet", record))

    def _packet_to_record(self, packet: object) -> PacketRecord:
        """Extract the fields needed for display and export from a Scapy packet."""

        timestamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        source_ip = "-"
        destination_ip = "-"
        protocol = "IPv4"
        source_port = "-"
        destination_port = "-"
        payload_preview = "-"
        packet_length = len(bytes(packet)) if hasattr(packet, "__bytes__") else 0

        if IP is not None and packet.haslayer(IP):
            ip_layer = packet[IP]
            source_ip = getattr(ip_layer, "src", "-") or "-"
            destination_ip = getattr(ip_layer, "dst", "-") or "-"

        if TCP is not None and packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            protocol = "TCP"
            source_port = str(getattr(tcp_layer, "sport", "-"))
            destination_port = str(getattr(tcp_layer, "dport", "-"))
        elif UDP is not None and packet.haslayer(UDP):
            udp_layer = packet[UDP]
            protocol = "UDP"
            source_port = str(getattr(udp_layer, "sport", "-"))
            destination_port = str(getattr(udp_layer, "dport", "-"))
        elif ICMP is not None and packet.haslayer(ICMP):
            protocol = "ICMP"

        if Raw is not None and packet.haslayer(Raw):
            payload_bytes = bytes(packet[Raw].load)
            payload_preview = self._safe_payload_preview(payload_bytes)

        self.packet_index += 1
        return PacketRecord(
            number=self.packet_index,
            timestamp=timestamp,
            source_ip=source_ip,
            destination_ip=destination_ip,
            protocol=protocol,
            length=packet_length,
            source_port=source_port,
            destination_port=destination_port,
            payload_preview=payload_preview,
        )

    def _safe_payload_preview(self, payload_bytes: bytes) -> str:
        """Return a bounded, printable payload preview that is safe for the GUI."""

        text = payload_bytes.decode("utf-8", errors="replace")
        text = " ".join(part for part in text.split())
        text = "".join(character if character.isprintable() else "." for character in text)
        if len(text) > 100:
            return f"{text[:100]}..."
        return text or "-"

    def _poll_queue(self) -> None:
        """Process queued capture results on the Tkinter main thread."""

        try:
            while True:
                event_type, payload = self.packet_queue.get_nowait()
                if event_type == "packet" and isinstance(payload, PacketRecord):
                    self._handle_packet_record(payload)
                elif event_type == "error" and isinstance(payload, str):
                    self._handle_capture_error(payload)
                elif event_type == "status" and payload == "stopped":
                    self._handle_capture_stop()
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._poll_queue)

    def _handle_packet_record(self, packet: PacketRecord) -> None:
        """Update application state after a packet has been captured."""

        self.all_packets.append(packet)
        self._increment_statistics(packet)
        if self._packet_matches_search(packet):
            self.filtered_packets.append(packet)
            self.packet_tree.insert("", "end", iid=str(packet.number), values=packet.table_values(self.current_mode))
        self._update_status_labels()

    def _increment_statistics(self, packet: PacketRecord) -> None:
        """Increment the live statistics counters for Version 2."""

        self.total_packets += 1
        if packet.protocol == "TCP":
            self.tcp_packets += 1
        elif packet.protocol == "UDP":
            self.udp_packets += 1
        elif packet.protocol == "ICMP":
            self.icmp_packets += 1
        self._refresh_statistics()

    def _refresh_statistics(self) -> None:
        """Render the live packet counters in the statistics panel."""

        self.total_packets_var.set(str(self.total_packets))
        self.tcp_packets_var.set(str(self.tcp_packets))
        self.udp_packets_var.set(str(self.udp_packets))
        self.icmp_packets_var.set(str(self.icmp_packets))

    def _update_status_labels(self) -> None:
        """Keep the header counters aligned with the capture state."""

        self.packet_count_var.set(f"Packets Captured: {self.total_packets}")

    def _handle_capture_error(self, message: str) -> None:
        """Show a friendly error message and stop the capture thread cleanly."""

        self.capture_active = False
        self.capture_status_var.set("Capture Status: Error")
        messagebox.showerror("Capture Error", message)
        self.stop_event.set()
        self._update_status_labels()

    def _handle_capture_stop(self) -> None:
        """Refresh the UI when background capture has ended."""

        self.capture_active = False
        self.capture_status_var.set("Capture Status: Stopped")
        self._update_status_labels()

    def stop_capture(self) -> None:
        """Request the background capture loop to terminate gracefully."""

        if not self.capture_active:
            return

        self.stop_event.set()
        self.capture_active = False
        self.capture_status_var.set("Capture Status: Stopping...")
        if self.capture_thread and self.capture_thread.is_alive():
            self.root.after(200, self._finalize_stop)
        else:
            self._finalize_stop()

    def _finalize_stop(self) -> None:
        """Finish the stop operation once the worker thread has exited."""

        if self.capture_thread and self.capture_thread.is_alive():
            self.root.after(200, self._finalize_stop)
            return
        self.capture_status_var.set("Capture Status: Stopped")
        self._update_status_labels()

    def clear_packets(self) -> None:
        """Clear all captured packets and reset the statistics dashboard."""

        if self.capture_active and not messagebox.askyesno(
            "Clear Packets",
            "Packet capture is still running. Clear the current packet list and statistics?",
        ):
            return

        self.all_packets.clear()
        self.filtered_packets.clear()
        self.packet_index = 0
        self.total_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0
        self.packet_tree.delete(*self.packet_tree.get_children())
        self._refresh_statistics()
        self._update_status_labels()
        self._update_selected_packet(None)

    def _on_packet_selected(self, _event: tk.Event) -> None:
        """Display the selected row in the packet details panel."""

        selection = self.packet_tree.selection()
        if not selection:
            self._update_selected_packet(None)
            return

        packet_number = int(selection[0])
        packet = next((item for item in self.all_packets if item.number == packet_number), None)
        self._update_selected_packet(packet)

    def _update_selected_packet(self, packet: Optional[PacketRecord]) -> None:
        """Populate the details panel for the selected packet or clear it."""

        if packet is None:
            for variable in self.detail_vars.values():
                variable.set("-")
            self._set_payload_preview("-")
            return

        self.detail_vars["number"].set(str(packet.number))
        self.detail_vars["timestamp"].set(packet.timestamp)
        self.detail_vars["source_ip"].set(packet.source_ip)
        self.detail_vars["destination_ip"].set(packet.destination_ip)
        self.detail_vars["protocol"].set(packet.protocol)
        self.detail_vars["source_port"].set(packet.source_port)
        self.detail_vars["destination_port"].set(packet.destination_port)
        self.detail_vars["length"].set(f"{packet.length} Bytes")
        self._set_payload_preview(packet.payload_preview)

    def _set_payload_preview(self, text: str) -> None:
        """Write text into the payload preview box safely."""

        self.payload_preview.configure(state="normal")
        self.payload_preview.delete("1.0", "end")
        self.payload_preview.insert("1.0", text)
        self.payload_preview.configure(state="disabled")

    def export_csv(self) -> None:
        """Export captured packets to CSV in the exports folder."""

        if not self.all_packets:
            messagebox.showinfo("Export CSV", "There are no packets to export yet.")
            return

        EXPORT_DIR.mkdir(parents=True, exist_ok=True)
        default_name = f"packet_capture_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        file_path = filedialog.asksaveasfilename(
            title="Export Packet Capture",
            initialdir=str(EXPORT_DIR),
            initialfile=default_name,
            defaultextension=".csv",
            filetypes=(("CSV files", "*.csv"), ("All files", "*.*")),
        )
        if not file_path:
            return

        try:
            with open(file_path, "w", newline="", encoding="utf-8") as csv_file:
                writer = csv.writer(csv_file)
                writer.writerow(
                    [
                        "Packet Number",
                        "Timestamp",
                        "Source IP",
                        "Destination IP",
                        "Protocol",
                        "Length",
                        "Source Port",
                        "Destination Port",
                    ]
                )
                for packet in self.all_packets:
                    writer.writerow(packet.csv_row())
        except OSError as exc:
            messagebox.showerror("Export Failed", f"Unable to export the CSV file:\n{exc}")
            return

        messagebox.showinfo("Export Successful", f"Packets exported successfully to:\n{file_path}")

    def on_close(self) -> None:
        """Stop background work and close the application cleanly."""

        self.stop_event.set()
        self.capture_active = False
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=1.5)
        self.root.destroy()

    def _populate_packet_tree(self) -> None:
        """Ensure the table is synchronized with the current packet list."""

        self._refresh_table()
        self._refresh_statistics()
        self._update_status_labels()


def main() -> None:
    """Start the Tkinter application."""

    root = tk.Tk()
    app = NetworkPacketAnalyzerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
