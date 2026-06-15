"""
NetScope Pro - Professional cybersecurity network packet analyzer.

Entry point for the desktop application. Provides a dark-themed CustomTkinter
interface with live packet capture, statistics, and CSV export capabilities.
"""

from __future__ import annotations

import sys
import threading
from typing import Dict, List, Optional

import customtkinter as ctk
from tkinter import messagebox

from dashboard import (
    COLORS,
    DashboardPage,
    ExportPage,
    LiveCapturePage,
    StatisticsPage,
)
from packet_sniffer import PacketSniffer
from utils import (
    AppLogger,
    CSVExporter,
    DEFAULT_INTERFACE_LABEL,
    NetworkInterfaceManager,
    PacketRecord,
    PacketStatistics,
    ensure_directories,
)


class NetScopeProApp(ctk.CTk):
    """
    Main application window orchestrating navigation, capture, and UI updates.
    """

    NAV_ITEMS = [
        ("dashboard", "Dashboard", "📊"),
        ("capture", "Live Capture", "📡"),
        ("statistics", "Statistics", "📈"),
        ("export", "Export Data", "💾"),
    ]

    MAX_PACKETS = 10_000
    UI_REFRESH_MS = 500
    VERSION = "1.1.0"

    def __init__(self) -> None:
        """Initialize the application window, data stores, and UI layout."""
        super().__init__()

        ensure_directories()
        AppLogger.info("NetScope Pro starting...")

        self._statistics = PacketStatistics()
        self._packets: List[PacketRecord] = []
        self._packet_lock = threading.Lock()
        self._exporter = CSVExporter()
        self._selected_interface = DEFAULT_INTERFACE_LABEL
        self._sniffer = PacketSniffer(
            on_packet=self._on_packet_captured,
            statistics=self._statistics,
            interface=NetworkInterfaceManager.resolve_interface(
                self._selected_interface
            ),
        )

        self._pages: Dict[str, ctk.CTkFrame] = {}
        self._nav_buttons: Dict[str, ctk.CTkButton] = {}
        self._active_page: Optional[str] = None
        self._pending_ui_update = False

        self._configure_window()
        self._build_sidebar()
        self._build_pages()
        self._show_page("dashboard")
        self._schedule_ui_refresh()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        AppLogger.info("Application initialized successfully.")

    def _configure_window(self) -> None:
        """Apply window title, size, theme, and appearance settings."""
        self.title("NetScope Pro — Network Packet Analyzer")
        self.geometry("1280x820")
        self.minsize(1024, 680)
        self.configure(fg_color=COLORS["bg_dark"])

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

    def _build_sidebar(self) -> None:
        """Build the left sidebar with branding and navigation buttons."""
        self._sidebar = ctk.CTkFrame(
            self,
            width=220,
            fg_color=COLORS["bg_sidebar"],
            corner_radius=0,
        )
        self._sidebar.pack(side="left", fill="y")
        self._sidebar.pack_propagate(False)

        brand_frame = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        brand_frame.pack(fill="x", padx=16, pady=(24, 20))

        ctk.CTkLabel(
            brand_frame,
            text="NetScope",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            brand_frame,
            text="PRO",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=COLORS["accent"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            brand_frame,
            text="Cybersecurity Analyzer",
            font=ctk.CTkFont(size=10),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(4, 0))

        ctk.CTkFrame(
            self._sidebar,
            height=1,
            fg_color=COLORS["border"],
        ).pack(fill="x", padx=16, pady=8)

        nav_frame = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        nav_frame.pack(fill="x", padx=12, pady=8)

        for page_id, label, icon in self.NAV_ITEMS:
            btn = ctk.CTkButton(
                nav_frame,
                text=f"  {icon}  {label}",
                anchor="w",
                height=40,
                fg_color="transparent",
                hover_color=COLORS["bg_card"],
                text_color=COLORS["text_secondary"],
                font=ctk.CTkFont(size=13),
                command=lambda pid=page_id: self._show_page(pid),
            )
            btn.pack(fill="x", pady=3)
            self._nav_buttons[page_id] = btn

        spacer = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        spacer.pack(fill="both", expand=True)

        self._packet_count_label = ctk.CTkLabel(
            self._sidebar,
            text="Packets: 0",
            font=ctk.CTkFont(size=11),
            text_color=COLORS["text_secondary"],
        )
        self._packet_count_label.pack(padx=16, pady=(0, 8), anchor="w")

        ctk.CTkLabel(
            self._sidebar,
            text=f"v{self.VERSION}",
            font=ctk.CTkFont(size=10),
            text_color=COLORS["text_secondary"],
        ).pack(padx=16, pady=(0, 20), anchor="w")

        self._content_area = ctk.CTkFrame(self, fg_color=COLORS["bg_dark"], corner_radius=0)
        self._content_area.pack(side="right", fill="both", expand=True)

    def _build_pages(self) -> None:
        """Instantiate all navigation pages and register them in the content area."""
        self._pages["dashboard"] = DashboardPage(
            self._content_area,
            statistics=self._statistics,
            get_packets=self._get_packets,
        )
        self._pages["capture"] = LiveCapturePage(
            self._content_area,
            on_start=self._start_capture,
            on_stop=self._stop_capture,
            on_clear=self._clear_packets,
            get_packets=self._get_packets,
            is_capturing=self._is_capturing,
            get_interfaces=self._get_interfaces,
            on_interface_change=self._set_interface,
            get_selected_interface=self._get_selected_interface,
        )
        self._pages["statistics"] = StatisticsPage(
            self._content_area,
            statistics=self._statistics,
        )
        self._pages["export"] = ExportPage(
            self._content_area,
            get_packets=self._get_packets,
            exporter=self._exporter,
            on_exported=lambda _: AppLogger.info("Export completed from UI."),
        )

    def _show_page(self, page_id: str) -> None:
        """
        Switch the visible content page and highlight the active nav button.

        Args:
            page_id: Identifier key for the target page.
        """
        for pid, page in self._pages.items():
            page.pack_forget()

        self._pages[page_id].pack(fill="both", expand=True)
        self._active_page = page_id

        for pid, btn in self._nav_buttons.items():
            if pid == page_id:
                btn.configure(
                    fg_color=COLORS["bg_card"],
                    text_color=COLORS["text_primary"],
                    border_width=1,
                    border_color=COLORS["border"],
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    text_color=COLORS["text_secondary"],
                    border_width=0,
                )

        if page_id == "capture":
            capture_page: LiveCapturePage = self._pages["capture"]  # type: ignore
            capture_page.refresh_interfaces()

        self._refresh_current_page()
        AppLogger.debug(f"Navigated to page: {page_id}")

    def _refresh_current_page(self) -> None:
        """Refresh the currently visible page with latest data."""
        if not self._active_page:
            return

        page = self._pages[self._active_page]
        if hasattr(page, "refresh"):
            page.refresh()
        elif hasattr(page, "refresh_table"):
            page.refresh_table()
        elif hasattr(page, "sync_capture_state"):
            page.sync_capture_state()

    def _get_packets(self) -> List[PacketRecord]:
        """
        Return a thread-safe copy of the captured packet list.

        Returns:
            List of PacketRecord objects.
        """
        with self._packet_lock:
            return list(self._packets)

    def _get_interfaces(self) -> List[str]:
        """
        Return available network interfaces for the capture dropdown.

        Returns:
            List of interface labels including the default option.
        """
        return NetworkInterfaceManager.list_interfaces()

    def _get_selected_interface(self) -> str:
        """
        Return the currently selected interface label.

        Returns:
            Interface dropdown label string.
        """
        return self._selected_interface

    def _set_interface(self, selection: str) -> None:
        """
        Update the capture interface from the UI dropdown.

        Args:
            selection: Interface label selected by the user.

        Raises:
            RuntimeError: If capture is active when change is attempted.
        """
        resolved = NetworkInterfaceManager.resolve_interface(selection)
        self._sniffer.set_interface(resolved)
        self._selected_interface = selection
        AppLogger.info(f"Interface changed to: {selection}")

    def _is_capturing(self) -> bool:
        """
        Check whether the packet sniffer is currently active.

        Returns:
            True if capture is running.
        """
        return self._sniffer.is_running

    def _on_packet_captured(self, packet: PacketRecord) -> None:
        """
        Handle a newly captured packet from the sniffer thread.

        Args:
            packet: Parsed PacketRecord from Scapy.
        """
        with self._packet_lock:
            self._packets.append(packet)
            if len(self._packets) > self.MAX_PACKETS:
                self._packets = self._packets[-self.MAX_PACKETS :]

        self._pending_ui_update = True

    def _start_capture(self) -> None:
        """Start live packet capture with error handling."""
        try:
            self._sniffer.start()
            capture_page: LiveCapturePage = self._pages["capture"]  # type: ignore
            capture_page.sync_capture_state()
            AppLogger.info("Capture started from UI.")
        except RuntimeError as exc:
            messagebox.showwarning("Capture Active", str(exc))
            AppLogger.warning(str(exc))
        except Exception as exc:
            messagebox.showerror(
                "Capture Error",
                f"Failed to start capture:\n{exc}\n\n"
                "Run as Administrator (Windows) or with sudo (Linux/macOS).",
            )
            AppLogger.error(f"Start capture failed: {exc}")

    def _stop_capture(self) -> None:
        """Stop live packet capture."""
        self._sniffer.stop()
        capture_page: LiveCapturePage = self._pages["capture"]  # type: ignore
        capture_page.sync_capture_state()
        AppLogger.info("Capture stopped from UI.")

    def _clear_packets(self) -> None:
        """Clear all captured packets and reset statistics."""
        with self._packet_lock:
            self._packets.clear()
        self._statistics.reset()
        self._update_sidebar_stats()
        self._refresh_current_page()
        AppLogger.info("Packet buffer and statistics cleared.")

    def _update_sidebar_stats(self) -> None:
        """Update the sidebar packet count label."""
        count = self._statistics.total
        self._packet_count_label.configure(text=f"Packets: {count:,}")

    def _schedule_ui_refresh(self) -> None:
        """Schedule periodic UI refresh on the main thread."""
        self._refresh_ui()
        self.after(self.UI_REFRESH_MS, self._schedule_ui_refresh)

    def _refresh_ui(self) -> None:
        """Refresh visible UI elements when new packets arrive."""
        self._update_sidebar_stats()

        if self._active_page == "capture" and self._pending_ui_update:
            capture_page: LiveCapturePage = self._pages["capture"]  # type: ignore
            capture_page.refresh_table(scroll_to_bottom=True)
            self._pending_ui_update = False
        elif self._active_page in ("dashboard", "statistics"):
            page = self._pages[self._active_page]
            if hasattr(page, "refresh"):
                page.refresh()

    def _on_close(self) -> None:
        """Gracefully stop capture and destroy the application window."""
        if self._sniffer.is_running:
            self._sniffer.stop()
        AppLogger.info("NetScope Pro shutting down.")
        self.destroy()


def main() -> None:
    """
    Application entry point. Creates and runs the main event loop.
    """
    try:
        app = NetScopeProApp()
        app.mainloop()
    except Exception as exc:
        AppLogger.error(f"Fatal error: {exc}")
        messagebox.showerror("Fatal Error", f"Application failed to start:\n{exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
