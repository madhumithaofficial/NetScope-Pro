"""
NetScope Pro - UI page components for dashboard, capture, statistics, and export.
"""

from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional

import customtkinter as ctk
import matplotlib.pyplot as plt
import tkinter as tk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from utils import (
    CSVExporter,
    DEFAULT_INTERFACE_LABEL,
    PacketRecord,
    PacketStatistics,
)


# ---------------------------------------------------------------------------
# Theme constants
# ---------------------------------------------------------------------------

COLORS = {
    "bg_dark": "#0d1117",
    "bg_card": "#161b22",
    "bg_sidebar": "#010409",
    "accent": "#238636",
    "accent_hover": "#2ea043",
    "danger": "#da3633",
    "warning": "#d29922",
    "info": "#58a6ff",
    "text_primary": "#e6edf3",
    "text_secondary": "#8b949e",
    "border": "#30363d",
    "tcp": "#58a6ff",
    "udp": "#3fb950",
    "icmp": "#d29922",
}


def _configure_matplotlib_dark() -> None:
    """
    Apply dark-theme styling to Matplotlib figures for UI consistency.
    """
    plt.style.use("dark_background")
    plt.rcParams.update(
        {
            "figure.facecolor": COLORS["bg_card"],
            "axes.facecolor": COLORS["bg_dark"],
            "axes.edgecolor": COLORS["border"],
            "axes.labelcolor": COLORS["text_primary"],
            "xtick.color": COLORS["text_secondary"],
            "ytick.color": COLORS["text_secondary"],
            "text.color": COLORS["text_primary"],
            "grid.color": COLORS["border"],
            "grid.alpha": 0.4,
        }
    )


_configure_matplotlib_dark()


# ---------------------------------------------------------------------------
# Base page
# ---------------------------------------------------------------------------

class BasePage(ctk.CTkFrame):
    """
    Base frame for all navigation pages with a consistent header layout.
    """

    def __init__(self, master: ctk.CTk, title: str, subtitle: str = "") -> None:
        """
        Initialize a page with title and optional subtitle.

        Args:
            master: Parent CustomTkinter widget.
            title: Page heading text.
            subtitle: Optional descriptive subtitle.
        """
        super().__init__(master, fg_color=COLORS["bg_dark"])
        self._build_header(title, subtitle)

    def _build_header(self, title: str, subtitle: str) -> None:
        """
        Render the page header section.

        Args:
            title: Main heading text.
            subtitle: Secondary description text.
        """
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(20, 10))

        ctk.CTkLabel(
            header,
            text=title,
            font=ctk.CTkFont(size=26, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        if subtitle:
            ctk.CTkLabel(
                header,
                text=subtitle,
                font=ctk.CTkFont(size=13),
                text_color=COLORS["text_secondary"],
            ).pack(anchor="w", pady=(4, 0))


# ---------------------------------------------------------------------------
# Stat card widget
# ---------------------------------------------------------------------------

class StatCard(ctk.CTkFrame):
    """
    Reusable metric card for displaying a labeled statistic value.
    """

    def __init__(
        self,
        master: ctk.CTkFrame,
        label: str,
        value: str = "0",
        accent: str = COLORS["info"],
    ) -> None:
        """
        Create a statistic card widget.

        Args:
            master: Parent frame.
            label: Metric label text.
            value: Initial displayed value.
            accent: Accent color for the value text.
        """
        super().__init__(
            master,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )

        ctk.CTkLabel(
            self,
            text=label,
            font=ctk.CTkFont(size=12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=16, pady=(14, 0))

        self._value_label = ctk.CTkLabel(
            self,
            text=value,
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color=accent,
        )
        self._value_label.pack(anchor="w", padx=16, pady=(4, 14))

    def set_value(self, value: str) -> None:
        """
        Update the displayed metric value.

        Args:
            value: New value string to show on the card.
        """
        self._value_label.configure(text=value)


# ---------------------------------------------------------------------------
# Dashboard page
# ---------------------------------------------------------------------------

class DashboardPage(BasePage):
    """
    Overview page showing key metrics and a protocol distribution chart.
    """

    def __init__(
        self,
        master: ctk.CTk,
        statistics: PacketStatistics,
        get_packets: Callable[[], List[PacketRecord]],
    ) -> None:
        """
        Initialize the dashboard with live statistics bindings.

        Args:
            master: Parent application window.
            statistics: Shared packet statistics object.
            get_packets: Callable returning current packet list.
        """
        super().__init__(
            master,
            title="Dashboard",
            subtitle="Real-time network monitoring overview",
        )
        self._statistics = statistics
        self._get_packets = get_packets
        self._cards: dict = {}
        self._build_content()

    def _build_content(self) -> None:
        """Build stat cards and embedded chart on the dashboard."""
        cards_frame = ctk.CTkFrame(self, fg_color="transparent")
        cards_frame.pack(fill="x", padx=24, pady=10)
        cards_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        card_defs = [
            ("total", "Total Packets", COLORS["text_primary"]),
            ("tcp", "TCP", COLORS["tcp"]),
            ("udp", "UDP", COLORS["udp"]),
            ("icmp", "ICMP", COLORS["icmp"]),
        ]

        for idx, (key, label, color) in enumerate(card_defs):
            card = StatCard(cards_frame, label=label, accent=color)
            card.grid(row=0, column=idx, padx=6, sticky="nsew")
            self._cards[key] = card

        chart_frame = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        chart_frame.pack(fill="both", expand=True, padx=24, pady=(10, 24))

        ctk.CTkLabel(
            chart_frame,
            text="Protocol Distribution",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=16, pady=(12, 0))

        chart_host = tk.Frame(chart_frame, bg=COLORS["bg_card"])
        chart_host.pack(fill="both", expand=True, padx=12, pady=12)

        self._figure = Figure(figsize=(6, 3), dpi=100)
        self._ax = self._figure.add_subplot(111)
        self._chart_canvas = FigureCanvasTkAgg(self._figure, master=chart_host)
        self._chart_canvas.get_tk_widget().pack(fill="both", expand=True)

        self.refresh()

    def refresh(self) -> None:
        """Refresh stat cards and chart from current statistics."""
        stats = self._statistics.as_dict()
        self._cards["total"].set_value(str(stats["total"]))
        self._cards["tcp"].set_value(str(stats["tcp"]))
        self._cards["udp"].set_value(str(stats["udp"]))
        self._cards["icmp"].set_value(str(stats["icmp"]))
        self._update_chart(stats)

    def _update_chart(self, stats: dict) -> None:
        """
        Redraw the protocol bar chart.

        Args:
            stats: Dictionary with tcp, udp, and icmp counts.
        """
        self._ax.clear()
        labels = ["TCP", "UDP", "ICMP"]
        values = [stats["tcp"], stats["udp"], stats["icmp"]]
        colors = [COLORS["tcp"], COLORS["udp"], COLORS["icmp"]]

        bars = self._ax.bar(labels, values, color=colors, edgecolor=COLORS["border"])
        self._ax.set_ylabel("Packet Count")
        self._ax.set_title("Captured Protocols", fontsize=11, pad=10)
        self._ax.grid(axis="y", linestyle="--", alpha=0.3)

        for bar, value in zip(bars, values):
            if value > 0:
                self._ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height(),
                    str(value),
                    ha="center",
                    va="bottom",
                    fontsize=9,
                )

        self._figure.tight_layout()
        self._chart_canvas.draw()


# ---------------------------------------------------------------------------
# Packet detail panel
# ---------------------------------------------------------------------------

class PacketDetailPanel(ctk.CTkFrame):
    """
    Read-only inspector panel showing full details of a selected packet.
    """

    def __init__(self, master: ctk.CTkFrame) -> None:
        """
        Initialize the packet detail inspector panel.

        Args:
            master: Parent frame widget.
        """
        super().__init__(
            master,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=12, pady=(10, 4))

        ctk.CTkLabel(
            header,
            text="Packet Inspector",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkLabel(
            header,
            text="Select a row to inspect  •  Double-click for details",
            font=ctk.CTkFont(size=10),
            text_color=COLORS["text_secondary"],
        ).pack(side="right")

        self._detail_box = ctk.CTkTextbox(
            self,
            height=160,
            fg_color=COLORS["bg_dark"],
            text_color=COLORS["text_secondary"],
            font=ctk.CTkFont(family="Consolas", size=11),
            activate_scrollbars=True,
            wrap="none",
        )
        self._detail_box.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self._detail_box.configure(state="disabled")
        self.show_placeholder()

    def show_placeholder(self) -> None:
        """Display the default placeholder message when no packet is selected."""
        self._set_text(
            "  No packet selected.\n\n"
            "  Click a row in the table above to inspect packet details,\n"
            "  including ports, TTL, flags, and layer summaries."
        )

    def show_packet(self, packet: PacketRecord) -> None:
        """
        Display full detail text for a captured packet.

        Args:
            packet: PacketRecord to render in the inspector.
        """
        self._set_text(packet.format_detail())

    def clear(self) -> None:
        """Reset the inspector to the placeholder state."""
        self.show_placeholder()

    def _set_text(self, text: str) -> None:
        """
        Replace the contents of the detail text box.

        Args:
            text: Text to display in the inspector.
        """
        self._detail_box.configure(state="normal")
        self._detail_box.delete("1.0", "end")
        self._detail_box.insert("1.0", text)
        self._detail_box.configure(state="disabled")


# ---------------------------------------------------------------------------
# Live Capture page
# ---------------------------------------------------------------------------

class LiveCapturePage(BasePage):
    """
    Live packet capture page with controls, search, and packet table.
    """

    COLUMNS = ("Timestamp", "Source IP", "Destination IP", "Protocol", "Length")

    def __init__(
        self,
        master: ctk.CTk,
        on_start: Callable[[], None],
        on_stop: Callable[[], None],
        on_clear: Callable[[], None],
        get_packets: Callable[[], List[PacketRecord]],
        is_capturing: Callable[[], bool],
        get_interfaces: Callable[[], List[str]],
        on_interface_change: Callable[[str], None],
        get_selected_interface: Callable[[], str],
    ) -> None:
        """
        Initialize the live capture interface.

        Args:
            master: Parent application window.
            on_start: Callback to start packet capture.
            on_stop: Callback to stop packet capture.
            on_clear: Callback to clear captured packets.
            get_packets: Callable returning current packet list.
            is_capturing: Callable returning capture active state.
            get_interfaces: Callable returning available interface names.
            on_interface_change: Callback when user selects a new interface.
            get_selected_interface: Callable returning current interface label.
        """
        super().__init__(
            master,
            title="Live Capture",
            subtitle="Monitor network traffic in real time",
        )
        self._on_start = on_start
        self._on_stop = on_stop
        self._on_clear = on_clear
        self._get_packets = get_packets
        self._is_capturing = is_capturing
        self._get_interfaces = get_interfaces
        self._on_interface_change = on_interface_change
        self._get_selected_interface = get_selected_interface
        self._search_var = ctk.StringVar(value="")
        self._search_var.trace_add("write", lambda *_: self.refresh_table())
        self._row_ids: List[str] = []
        self._packet_index_map: dict = {}
        self._build_content()

    def _build_content(self) -> None:
        """Build toolbar controls, search bar, and packet table."""
        toolbar = ctk.CTkFrame(self, fg_color="transparent")
        toolbar.pack(fill="x", padx=24, pady=(0, 10))

        self._start_btn = ctk.CTkButton(
            toolbar,
            text="▶  Start",
            width=110,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._handle_start,
        )
        self._start_btn.pack(side="left", padx=(0, 8))

        self._stop_btn = ctk.CTkButton(
            toolbar,
            text="■  Stop",
            width=110,
            fg_color=COLORS["danger"],
            hover_color="#f85149",
            command=self._handle_stop,
            state="disabled",
        )
        self._stop_btn.pack(side="left", padx=(0, 8))

        self._clear_btn = ctk.CTkButton(
            toolbar,
            text="✕  Clear",
            width=110,
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["border"],
            border_width=1,
            border_color=COLORS["border"],
            command=self._handle_clear,
        )
        self._clear_btn.pack(side="left", padx=(0, 16))

        ctk.CTkLabel(
            toolbar,
            text="Interface:",
            font=ctk.CTkFont(size=13),
            text_color=COLORS["text_secondary"],
        ).pack(side="left")

        self._interface_combo = ctk.CTkComboBox(
            toolbar,
            values=self._get_interfaces(),
            width=200,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            button_color=COLORS["border"],
            button_hover_color=COLORS["text_secondary"],
            dropdown_fg_color=COLORS["bg_card"],
            command=self._handle_interface_change,
        )
        self._interface_combo.set(self._get_selected_interface())
        self._interface_combo.pack(side="left", padx=(8, 16))

        ctk.CTkLabel(
            toolbar,
            text="Search:",
            font=ctk.CTkFont(size=13),
            text_color=COLORS["text_secondary"],
        ).pack(side="left")

        self._search_entry = ctk.CTkEntry(
            toolbar,
            textvariable=self._search_var,
            width=280,
            placeholder_text="Filter by IP, protocol, timestamp...",
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
        )
        self._search_entry.pack(side="left", padx=(8, 0))

        self._status_label = ctk.CTkLabel(
            toolbar,
            text="● Idle",
            font=ctk.CTkFont(size=12),
            text_color=COLORS["text_secondary"],
        )
        self._status_label.pack(side="right")

        table_container = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        table_container.pack(fill="both", expand=True, padx=24, pady=(0, 8))

        import tkinter as tk
        from tkinter import ttk

        style = ttk.Style()
        style.theme_use("clam")
        style.configure(
            "NetScope.Treeview",
            background=COLORS["bg_dark"],
            foreground=COLORS["text_primary"],
            fieldbackground=COLORS["bg_dark"],
            borderwidth=0,
            rowheight=28,
            font=("Segoe UI", 10),
        )
        style.configure(
            "NetScope.Treeview.Heading",
            background=COLORS["bg_sidebar"],
            foreground=COLORS["text_primary"],
            borderwidth=0,
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "NetScope.Treeview",
            background=[("selected", COLORS["accent"])],
            foreground=[("selected", COLORS["text_primary"])],
        )

        self._tree = ttk.Treeview(
            table_container,
            columns=self.COLUMNS,
            show="headings",
            style="NetScope.Treeview",
            selectmode="browse",
        )

        col_widths = {
            "Timestamp": 160,
            "Source IP": 140,
            "Destination IP": 140,
            "Protocol": 90,
            "Length": 80,
        }
        for col in self.COLUMNS:
            self._tree.heading(col, text=col)
            self._tree.column(col, width=col_widths.get(col, 100), anchor="center")

        scrollbar = ctk.CTkScrollbar(
            table_container,
            command=self._tree.yview,
        )
        self._tree.configure(yscrollcommand=scrollbar.set)

        self._tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
        scrollbar.pack(side="right", fill="y", padx=(0, 8), pady=8)

        self._tree.bind("<<TreeviewSelect>>", self._on_packet_select)
        self._tree.bind("<Double-1>", self._on_packet_select)

        self._detail_panel = PacketDetailPanel(self)
        self._detail_panel.pack(fill="x", padx=24, pady=(0, 8))

        self._count_label = ctk.CTkLabel(
            self,
            text="Showing 0 packets",
            font=ctk.CTkFont(size=11),
            text_color=COLORS["text_secondary"],
        )
        self._count_label.pack(anchor="w", padx=24, pady=(0, 8))

    def _handle_start(self) -> None:
        """Invoke start capture callback and update button states."""
        self._on_start()
        self._update_capture_ui(True)

    def _handle_stop(self) -> None:
        """Invoke stop capture callback and update button states."""
        self._on_stop()
        self._update_capture_ui(False)

    def _handle_clear(self) -> None:
        """Invoke clear callback and refresh the table."""
        self._on_clear()
        self._detail_panel.clear()
        self.refresh_table()

    def _handle_interface_change(self, selection: str) -> None:
        """
        Handle network interface selection from the dropdown.

        Args:
            selection: Interface label chosen by the user.
        """
        try:
            self._on_interface_change(selection)
        except RuntimeError as exc:
            from tkinter import messagebox

            messagebox.showwarning("Interface Locked", str(exc))
            self._interface_combo.set(self._get_selected_interface())

    def _on_packet_select(self, _event=None) -> None:
        """
        Show packet details when a table row is selected or double-clicked.

        Args:
            _event: Optional Tkinter event (unused).
        """
        selected = self._tree.selection()
        if not selected:
            return

        row_id = selected[0]
        packet_idx = self._packet_index_map.get(row_id)
        if packet_idx is None:
            return

        packets = self._get_packets()
        if 0 <= packet_idx < len(packets):
            self._detail_panel.show_packet(packets[packet_idx])

    def _update_capture_ui(self, capturing: bool) -> None:
        """
        Toggle control button states based on capture status.

        Args:
            capturing: True when capture is active.
        """
        if capturing:
            self._start_btn.configure(state="disabled")
            self._stop_btn.configure(state="normal")
            self._status_label.configure(
                text="● Capturing",
                text_color=COLORS["accent"],
            )
        else:
            self._start_btn.configure(state="normal")
            self._stop_btn.configure(state="disabled")
            self._status_label.configure(
                text="● Idle",
                text_color=COLORS["text_secondary"],
            )

    def refresh_table(self, scroll_to_bottom: bool = False) -> None:
        """
        Reload the packet table applying the current search filter.

        Args:
            scroll_to_bottom: Auto-scroll to newest row when True.
        """
        query = self._search_var.get().strip()
        packets = self._get_packets()

        for item in self._tree.get_children():
            self._tree.delete(item)
        self._row_ids.clear()
        self._packet_index_map.clear()

        visible = 0
        for idx, packet in enumerate(packets):
            if not packet.matches_search(query):
                continue
            row_id = self._tree.insert(
                "",
                "end",
                values=(
                    packet.timestamp,
                    packet.source_ip,
                    packet.destination_ip,
                    packet.protocol,
                    packet.length,
                ),
            )
            self._row_ids.append(row_id)
            self._packet_index_map[row_id] = idx
            visible += 1

        self._count_label.configure(
            text=f"Showing {visible} of {len(packets)} packets"
        )

        if scroll_to_bottom and self._row_ids:
            self._tree.see(self._row_ids[-1])

        if self._is_capturing():
            self._update_capture_ui(True)

    def sync_capture_state(self) -> None:
        """Synchronize UI controls with the current capture state."""
        self._update_capture_ui(self._is_capturing())
        self._sync_interface_controls()

    def refresh_interfaces(self) -> None:
        """Reload the interface dropdown with currently available adapters."""
        current = self._get_selected_interface()
        values = self._get_interfaces()
        self._interface_combo.configure(values=values)
        if current in values:
            self._interface_combo.set(current)
        else:
            self._interface_combo.set(DEFAULT_INTERFACE_LABEL)

    def _sync_interface_controls(self) -> None:
        """Enable or disable interface selection based on capture state."""
        if self._is_capturing():
            self._interface_combo.configure(state="disabled")
        else:
            self._interface_combo.configure(state="normal")


# ---------------------------------------------------------------------------
# Statistics page
# ---------------------------------------------------------------------------

class StatisticsPage(BasePage):
    """
    Detailed statistics page with pie and bar charts.
    """

    def __init__(self, master: ctk.CTk, statistics: PacketStatistics) -> None:
        """
        Initialize the statistics page.

        Args:
            master: Parent application window.
            statistics: Shared packet statistics object.
        """
        super().__init__(
            master,
            title="Statistics",
            subtitle="Protocol breakdown and traffic analysis",
        )
        self._statistics = statistics
        self._cards: dict = {}
        self._build_content()

    def _build_content(self) -> None:
        """Build stat cards and dual chart layout."""
        cards_frame = ctk.CTkFrame(self, fg_color="transparent")
        cards_frame.pack(fill="x", padx=24, pady=10)
        cards_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        for idx, (key, label, color) in enumerate(
            [
                ("total", "Total Packets", COLORS["text_primary"]),
                ("tcp", "TCP Count", COLORS["tcp"]),
                ("udp", "UDP Count", COLORS["udp"]),
                ("icmp", "ICMP Count", COLORS["icmp"]),
            ]
        ):
            card = StatCard(cards_frame, label=label, accent=color)
            card.grid(row=0, column=idx, padx=6, sticky="nsew")
            self._cards[key] = card

        charts = ctk.CTkFrame(self, fg_color="transparent")
        charts.pack(fill="both", expand=True, padx=24, pady=(10, 24))
        charts.grid_columnconfigure((0, 1), weight=1)
        charts.grid_rowconfigure(0, weight=1)

        pie_frame = ctk.CTkFrame(
            charts,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        pie_frame.grid(row=0, column=0, padx=(0, 8), sticky="nsew")

        bar_frame = ctk.CTkFrame(
            charts,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        bar_frame.grid(row=0, column=1, padx=(8, 0), sticky="nsew")

        pie_host = tk.Frame(pie_frame, bg=COLORS["bg_card"])
        pie_host.pack(fill="both", expand=True, padx=8, pady=8)
        self._pie_figure = Figure(figsize=(4, 3.5), dpi=100)
        self._pie_ax = self._pie_figure.add_subplot(111)
        self._pie_canvas = FigureCanvasTkAgg(self._pie_figure, master=pie_host)
        self._pie_canvas.get_tk_widget().pack(fill="both", expand=True)

        bar_host = tk.Frame(bar_frame, bg=COLORS["bg_card"])
        bar_host.pack(fill="both", expand=True, padx=8, pady=8)
        self._bar_figure = Figure(figsize=(4, 3.5), dpi=100)
        self._bar_ax = self._bar_figure.add_subplot(111)
        self._bar_canvas = FigureCanvasTkAgg(self._bar_figure, master=bar_host)
        self._bar_canvas.get_tk_widget().pack(fill="both", expand=True)

        self.refresh()

    def refresh(self) -> None:
        """Refresh stat cards and both charts."""
        stats = self._statistics.as_dict()
        self._cards["total"].set_value(str(stats["total"]))
        self._cards["tcp"].set_value(str(stats["tcp"]))
        self._cards["udp"].set_value(str(stats["udp"]))
        self._cards["icmp"].set_value(str(stats["icmp"]))
        self._update_pie_chart(stats)
        self._update_bar_chart(stats)

    def _update_pie_chart(self, stats: dict) -> None:
        """
        Redraw the protocol pie chart.

        Args:
            stats: Dictionary with protocol counts.
        """
        self._pie_ax.clear()
        labels = ["TCP", "UDP", "ICMP"]
        sizes = [stats["tcp"], stats["udp"], stats["icmp"]]
        colors = [COLORS["tcp"], COLORS["udp"], COLORS["icmp"]]

        if sum(sizes) == 0:
            self._pie_ax.text(
                0.5,
                0.5,
                "No data yet",
                ha="center",
                va="center",
                fontsize=12,
                color=COLORS["text_secondary"],
            )
            self._pie_ax.set_title("Protocol Share", fontsize=11)
        else:
            self._pie_ax.pie(
                sizes,
                labels=labels,
                colors=colors,
                autopct="%1.1f%%",
                startangle=140,
                textprops={"color": COLORS["text_primary"], "fontsize": 9},
            )
            self._pie_ax.set_title("Protocol Share", fontsize=11)

        self._pie_figure.tight_layout()
        self._pie_canvas.draw()

    def _update_bar_chart(self, stats: dict) -> None:
        """
        Redraw the protocol comparison bar chart.

        Args:
            stats: Dictionary with protocol counts.
        """
        self._bar_ax.clear()
        labels = ["TCP", "UDP", "ICMP"]
        values = [stats["tcp"], stats["udp"], stats["icmp"]]
        colors = [COLORS["tcp"], COLORS["udp"], COLORS["icmp"]]

        bars = self._bar_ax.bar(labels, values, color=colors, edgecolor=COLORS["border"])
        self._bar_ax.set_ylabel("Count")
        self._bar_ax.set_title("Protocol Comparison", fontsize=11)
        self._bar_ax.grid(axis="y", linestyle="--", alpha=0.3)

        for bar, value in zip(bars, values):
            if value > 0:
                self._bar_ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height(),
                    str(value),
                    ha="center",
                    va="bottom",
                    fontsize=9,
                )

        self._bar_figure.tight_layout()
        self._bar_canvas.draw()


# ---------------------------------------------------------------------------
# Export page
# ---------------------------------------------------------------------------

class ExportPage(BasePage):
    """
    Data export page for saving captured packets to CSV.
    """

    def __init__(
        self,
        master: ctk.CTk,
        get_packets: Callable[[], List[PacketRecord]],
        exporter: CSVExporter,
        on_exported: Optional[Callable[[Path], None]] = None,
    ) -> None:
        """
        Initialize the export page.

        Args:
            master: Parent application window.
            get_packets: Callable returning current packet list.
            exporter: CSVExporter instance for file operations.
            on_exported: Optional callback after successful export.
        """
        super().__init__(
            master,
            title="Export Data",
            subtitle="Save captured packets to CSV for analysis",
        )
        self._get_packets = get_packets
        self._exporter = exporter
        self._on_exported = on_exported
        self._build_content()

    def _build_content(self) -> None:
        """Build export controls and file list."""
        panel = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        panel.pack(fill="x", padx=24, pady=10)

        ctk.CTkLabel(
            panel,
            text="Export captured packets to a timestamped CSV file.",
            font=ctk.CTkFont(size=13),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=20, pady=(16, 8))

        btn_row = ctk.CTkFrame(panel, fg_color="transparent")
        btn_row.pack(anchor="w", padx=20, pady=(0, 16))

        ctk.CTkButton(
            btn_row,
            text="📁  Export to CSV",
            width=160,
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            command=self._handle_export,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            btn_row,
            text="↻  Refresh List",
            width=130,
            fg_color=COLORS["bg_dark"],
            hover_color=COLORS["border"],
            border_width=1,
            border_color=COLORS["border"],
            command=self.refresh_file_list,
        ).pack(side="left")

        self._status_label = ctk.CTkLabel(
            panel,
            text="",
            font=ctk.CTkFont(size=12),
            text_color=COLORS["info"],
        )
        self._status_label.pack(anchor="w", padx=20, pady=(0, 16))

        list_frame = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        list_frame.pack(fill="both", expand=True, padx=24, pady=(10, 24))

        ctk.CTkLabel(
            list_frame,
            text="Previous Exports",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=16, pady=(12, 8))

        self._file_list = ctk.CTkTextbox(
            list_frame,
            fg_color=COLORS["bg_dark"],
            text_color=COLORS["text_secondary"],
            font=ctk.CTkFont(family="Consolas", size=12),
            activate_scrollbars=True,
        )
        self._file_list.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self._file_list.configure(state="disabled")

        self.refresh_file_list()

    def _handle_export(self) -> None:
        """Export current packets to CSV and update status message."""
        packets = self._get_packets()
        if not packets:
            self._status_label.configure(
                text="⚠ No packets to export. Start a capture first.",
                text_color=COLORS["warning"],
            )
            return

        try:
            filepath = self._exporter.export(packets)
            self._status_label.configure(
                text=f"✓ Exported {len(packets)} packets to {filepath.name}",
                text_color=COLORS["accent"],
            )
            if self._on_exported:
                self._on_exported(filepath)
            self.refresh_file_list()
        except Exception as exc:
            self._status_label.configure(
                text=f"✗ Export failed: {exc}",
                text_color=COLORS["danger"],
            )

    def refresh_file_list(self) -> None:
        """Reload the list of previously exported CSV files."""
        files = self._exporter.list_exports()
        self._file_list.configure(state="normal")
        self._file_list.delete("1.0", "end")

        if not files:
            self._file_list.insert("1.0", "No exports yet.")
        else:
            for path in files:
                size_kb = path.stat().st_size / 1024
                modified = path.stat().st_mtime
                from datetime import datetime

                ts = datetime.fromtimestamp(modified).strftime("%Y-%m-%d %H:%M:%S")
                self._file_list.insert(
                    "end",
                    f"  {path.name}  |  {size_kb:.1f} KB  |  {ts}\n",
                )

        self._file_list.configure(state="disabled")
