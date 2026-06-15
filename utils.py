"""
NetScope Pro - Utility modules for logging, data models, and export operations.
"""

from __future__ import annotations

import csv
import logging
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
LOGS_DIR = BASE_DIR / "logs"
EXPORTS_DIR = BASE_DIR / "exports"

DEFAULT_INTERFACE_LABEL = "Default (Auto)"


def ensure_directories() -> None:
    """
    Create required application directories if they do not already exist.

    Ensures logs/ and exports/ folders are available before runtime operations.
    """
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Network interfaces
# ---------------------------------------------------------------------------

class NetworkInterfaceManager:
    """
    Discover and manage available network capture interfaces via Scapy.
    """

    @staticmethod
    def list_interfaces() -> List[str]:
        """
        Return a list of available network interfaces for packet capture.

        Returns:
            List starting with the default auto option, followed by interfaces.
        """
        interfaces = [DEFAULT_INTERFACE_LABEL]
        try:
            from scapy.all import get_if_list

            discovered = sorted(
                iface for iface in get_if_list() if iface and iface.strip()
            )
            interfaces.extend(discovered)
        except Exception as exc:
            AppLogger.warning(f"Could not enumerate interfaces: {exc}")

        return interfaces

    @staticmethod
    def resolve_interface(selection: str) -> Optional[str]:
        """
        Convert a UI interface label to a Scapy interface name.

        Args:
            selection: Value from the interface dropdown.

        Returns:
            Interface name for Scapy, or None for default/auto.
        """
        if not selection or selection == DEFAULT_INTERFACE_LABEL:
            return None
        return selection


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class PacketRecord:
    """
    Immutable representation of a captured network packet.

    Attributes:
        timestamp: Human-readable capture time.
        source_ip: Source IP address string.
        destination_ip: Destination IP address string.
        protocol: Protocol name (TCP, UDP, ICMP, or Other).
        length: Packet length in bytes.
        source_port: Source port for TCP/UDP, if present.
        destination_port: Destination port for TCP/UDP, if present.
        ttl: IP time-to-live value.
        flags: TCP flags or ICMP info string.
        icmp_type: ICMP type code, if applicable.
        icmp_code: ICMP code value, if applicable.
        info: Short human-readable summary of the packet.
        raw_summary: Multi-line Scapy layer summary for detail view.
    """

    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    length: int
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    ttl: Optional[int] = None
    flags: str = ""
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    info: str = ""
    raw_summary: str = ""

    def matches_search(self, query: str) -> bool:
        """
        Determine whether this packet matches a case-insensitive search query.

        Args:
            query: Search string to match against packet fields.

        Returns:
            True if any field contains the query; False otherwise.
        """
        if not query:
            return True
        needle = query.lower()
        haystack = (
            f"{self.timestamp} {self.source_ip} {self.destination_ip} "
            f"{self.protocol} {self.length} {self.source_port} "
            f"{self.destination_port} {self.flags} {self.info} "
            f"{self.raw_summary}"
        ).lower()
        return needle in haystack

    def format_detail(self) -> str:
        """
        Build a formatted multi-line detail string for the packet inspector.

        Returns:
            Human-readable packet detail text.
        """
        lines = [
            "═" * 52,
            "  PACKET DETAIL INSPECTOR",
            "═" * 52,
            "",
            f"  Timestamp       : {self.timestamp}",
            f"  Protocol        : {self.protocol}",
            f"  Packet Length   : {self.length} bytes",
            "",
            "  ── Network Layer ──",
            f"  Source IP       : {self.source_ip}",
            f"  Destination IP  : {self.destination_ip}",
            f"  TTL             : {self.ttl if self.ttl is not None else 'N/A'}",
            "",
        ]

        if self.protocol in ("TCP", "UDP"):
            lines.extend(
                [
                    "  ── Transport Layer ──",
                    f"  Source Port     : {self.source_port or 'N/A'}",
                    f"  Dest Port       : {self.destination_port or 'N/A'}",
                ]
            )
            if self.protocol == "TCP" and self.flags:
                lines.append(f"  TCP Flags       : {self.flags}")

        if self.protocol == "ICMP":
            lines.extend(
                [
                    "  ── ICMP Layer ──",
                    f"  ICMP Type       : {self.icmp_type if self.icmp_type is not None else 'N/A'}",
                    f"  ICMP Code       : {self.icmp_code if self.icmp_code is not None else 'N/A'}",
                ]
            )

        if self.info:
            lines.extend(["", f"  Info            : {self.info}"])

        if self.raw_summary:
            lines.extend(["", "  ── Layer Summary ──", self.raw_summary])

        lines.append("")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------

class PacketStatistics:
    """
    Thread-safe packet counter for aggregate protocol statistics.
    """

    def __init__(self) -> None:
        """Initialize all protocol counters to zero."""
        self._total: int = 0
        self._tcp: int = 0
        self._udp: int = 0
        self._icmp: int = 0

    def record(self, protocol: str) -> None:
        """
        Increment counters for a captured packet.

        Args:
            protocol: Protocol name from a PacketRecord.
        """
        self._total += 1
        proto = protocol.upper()
        if proto == "TCP":
            self._tcp += 1
        elif proto == "UDP":
            self._udp += 1
        elif proto == "ICMP":
            self._icmp += 1

    def reset(self) -> None:
        """Reset all counters to zero."""
        self._total = 0
        self._tcp = 0
        self._udp = 0
        self._icmp = 0

    @property
    def total(self) -> int:
        """Return total packet count."""
        return self._total

    @property
    def tcp(self) -> int:
        """Return TCP packet count."""
        return self._tcp

    @property
    def udp(self) -> int:
        """Return UDP packet count."""
        return self._udp

    @property
    def icmp(self) -> int:
        """Return ICMP packet count."""
        return self._icmp

    def as_dict(self) -> dict:
        """
        Export statistics as a dictionary.

        Returns:
            Dictionary with total, tcp, udp, and icmp keys.
        """
        return {
            "total": self._total,
            "tcp": self._tcp,
            "udp": self._udp,
            "icmp": self._icmp,
        }


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

class AppLogger:
    """
    Centralized application logger writing to file and console.
    """

    _instance: Optional["AppLogger"] = None

    def __init__(self, name: str = "NetScopePro") -> None:
        """
        Configure rotating file and stream handlers for the application.

        Args:
            name: Logger name used across the application.
        """
        ensure_directories()
        self._logger = logging.getLogger(name)
        self._logger.setLevel(logging.DEBUG)

        if not self._logger.handlers:
            log_file = LOGS_DIR / f"netscope_{datetime.now().strftime('%Y%m%d')}.log"
            formatter = logging.Formatter(
                "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )

            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(formatter)

            stream_handler = logging.StreamHandler()
            stream_handler.setLevel(logging.INFO)
            stream_handler.setFormatter(formatter)

            self._logger.addHandler(file_handler)
            self._logger.addHandler(stream_handler)

    @classmethod
    def get_logger(cls) -> logging.Logger:
        """
        Return the singleton application logger instance.

        Returns:
            Configured logging.Logger object.
        """
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance._logger

    @staticmethod
    def info(message: str) -> None:
        """
        Log an informational message.

        Args:
            message: Text to write to the log.
        """
        AppLogger.get_logger().info(message)

    @staticmethod
    def warning(message: str) -> None:
        """
        Log a warning message.

        Args:
            message: Text to write to the log.
        """
        AppLogger.get_logger().warning(message)

    @staticmethod
    def error(message: str) -> None:
        """
        Log an error message.

        Args:
            message: Text to write to the log.
        """
        AppLogger.get_logger().error(message)

    @staticmethod
    def debug(message: str) -> None:
        """
        Log a debug message.

        Args:
            message: Text to write to the log.
        """
        AppLogger.get_logger().debug(message)


# ---------------------------------------------------------------------------
# CSV Export
# ---------------------------------------------------------------------------

class CSVExporter:
    """
    Export captured packet records to timestamped CSV files.
    """

    CSV_HEADERS = [
        "Timestamp",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "TTL",
        "Flags",
        "Packet Length",
        "Info",
    ]

    def __init__(self, export_dir: Optional[Path] = None) -> None:
        """
        Initialize the exporter with a target directory.

        Args:
            export_dir: Optional override for the exports folder path.
        """
        ensure_directories()
        self._export_dir = export_dir or EXPORTS_DIR

    def export(self, packets: List[PacketRecord], filename: Optional[str] = None) -> Path:
        """
        Write packet records to a CSV file.

        Args:
            packets: List of PacketRecord objects to export.
            filename: Optional custom filename; auto-generated if omitted.

        Returns:
            Path to the created CSV file.

        Raises:
            ValueError: If the packet list is empty.
        """
        if not packets:
            raise ValueError("No packets available to export.")

        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"netscope_export_{timestamp}.csv"

        filepath = self._export_dir / filename
        with open(filepath, mode="w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(
                csvfile,
                fieldnames=self.CSV_HEADERS,
            )
            writer.writeheader()
            for packet in packets:
                writer.writerow(
                    {
                        "Timestamp": packet.timestamp,
                        "Source IP": packet.source_ip,
                        "Destination IP": packet.destination_ip,
                        "Protocol": packet.protocol,
                        "Source Port": packet.source_port or "",
                        "Destination Port": packet.destination_port or "",
                        "TTL": packet.ttl or "",
                        "Flags": packet.flags,
                        "Packet Length": packet.length,
                        "Info": packet.info,
                    }
                )

        AppLogger.info(f"Exported {len(packets)} packets to {filepath}")
        return filepath

    def list_exports(self) -> List[Path]:
        """
        List all CSV files in the exports directory.

        Returns:
            Sorted list of export file paths, newest first.
        """
        files = sorted(
            self._export_dir.glob("*.csv"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        return files
