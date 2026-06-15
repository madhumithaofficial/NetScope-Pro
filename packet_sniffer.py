"""
NetScope Pro - Network packet capture engine using Scapy.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import Callable, Optional

from scapy.all import ICMP, IP, TCP, UDP, sniff
from scapy.packet import Packet

from utils import AppLogger, PacketRecord, PacketStatistics


class PacketSniffer:
    """
    Background packet sniffer that captures TCP, UDP, and ICMP traffic via Scapy.

    Runs capture in a dedicated daemon thread and invokes a callback for each
    parsed packet so the UI can update without blocking.
    """

    SUPPORTED_PROTOCOLS = ("TCP", "UDP", "ICMP")

    def __init__(
        self,
        on_packet: Callable[[PacketRecord], None],
        statistics: PacketStatistics,
        interface: Optional[str] = None,
        bpf_filter: str = "tcp or udp or icmp",
    ) -> None:
        """
        Initialize the packet sniffer.

        Args:
            on_packet: Callback invoked with each captured PacketRecord.
            statistics: Shared statistics object updated on each capture.
            interface: Optional network interface name; None uses default.
            bpf_filter: Berkeley Packet Filter expression for Scapy.
        """
        self._on_packet = on_packet
        self._statistics = statistics
        self._interface = interface
        self._bpf_filter = bpf_filter
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    @property
    def is_running(self) -> bool:
        """
        Check whether the sniffer is actively capturing packets.

        Returns:
            True if capture is in progress; False otherwise.
        """
        return self._running

    @property
    def interface(self) -> Optional[str]:
        """
        Return the currently configured capture interface.

        Returns:
            Interface name or None for system default.
        """
        return self._interface

    def set_interface(self, interface: Optional[str]) -> None:
        """
        Set the network interface used for subsequent captures.

        Args:
            interface: Scapy interface name, or None for default.

        Raises:
            RuntimeError: If capture is currently active.
        """
        if self._running:
            raise RuntimeError("Cannot change interface while capture is running.")
        self._interface = interface
        AppLogger.info(f"Capture interface set to: {interface or 'default'}")

    def start(self) -> None:
        """
        Start packet capture on a background thread.

        Raises:
            RuntimeError: If capture is already running.
        """
        if self._running:
            raise RuntimeError("Packet capture is already running.")

        self._stop_event.clear()
        self._running = True
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="NetScopeSniffer",
            daemon=True,
        )
        self._thread.start()
        AppLogger.info(
            f"Packet capture started (interface={self._interface or 'default'}, "
            f"filter={self._bpf_filter})"
        )

    def stop(self) -> None:
        """
        Signal the sniffer to stop and wait for the capture thread to finish.
        """
        if not self._running:
            return

        self._stop_event.set()
        self._running = False

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)

        self._thread = None
        AppLogger.info("Packet capture stopped.")

    def _capture_loop(self) -> None:
        """
        Internal capture loop executed on the background thread.

        Uses Scapy sniff with a stop filter tied to the stop event.
        """
        try:
            sniff(
                iface=self._interface,
                filter=self._bpf_filter,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except PermissionError:
            AppLogger.error(
                "Permission denied. Run as Administrator/root to capture packets."
            )
            self._running = False
        except OSError as exc:
            AppLogger.error(f"Network interface error: {exc}")
            self._running = False
        except Exception as exc:
            AppLogger.error(f"Unexpected capture error: {exc}")
            self._running = False
        finally:
            self._running = False

    def _process_packet(self, packet: Packet) -> None:
        """
        Parse a raw Scapy packet and dispatch it to the callback.

        Args:
            packet: Raw packet object from Scapy sniff.
        """
        record = self._parse_packet(packet)
        if record is None:
            return

        self._statistics.record(record.protocol)
        try:
            self._on_packet(record)
        except Exception as exc:
            AppLogger.error(f"Packet callback error: {exc}")

    def _parse_packet(self, packet: Packet) -> Optional[PacketRecord]:
        """
        Extract display fields from a Scapy packet.

        Args:
            packet: Raw Scapy packet.

        Returns:
            PacketRecord if IP layer is present; None otherwise.
        """
        if IP not in packet:
            return None

        ip_layer = packet[IP]
        protocol = self._detect_protocol(packet)

        if protocol not in self.SUPPORTED_PROTOCOLS:
            return None

        source_port: Optional[int] = None
        dest_port: Optional[int] = None
        flags = ""
        icmp_type: Optional[int] = None
        icmp_code: Optional[int] = None
        info = ""

        if TCP in packet:
            tcp = packet[TCP]
            source_port = int(tcp.sport)
            dest_port = int(tcp.dport)
            flags = self._format_tcp_flags(tcp)
            info = f"{source_port} → {dest_port} [{flags}]"

        elif UDP in packet:
            udp = packet[UDP]
            source_port = int(udp.sport)
            dest_port = int(udp.dport)
            info = f"{source_port} → {dest_port}"

        elif ICMP in packet:
            icmp = packet[ICMP]
            icmp_type = int(icmp.type)
            icmp_code = int(icmp.code)
            flags = self._icmp_type_name(icmp_type)
            info = f"type={icmp_type} code={icmp_code} ({flags})"

        raw_summary = self._build_layer_summary(packet)

        return PacketRecord(
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            source_ip=ip_layer.src,
            destination_ip=ip_layer.dst,
            protocol=protocol,
            length=len(packet),
            source_port=source_port,
            destination_port=dest_port,
            ttl=int(ip_layer.ttl),
            flags=flags,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            info=info,
            raw_summary=raw_summary,
        )

    @staticmethod
    def _detect_protocol(packet: Packet) -> str:
        """
        Determine the transport-layer protocol of a packet.

        Args:
            packet: Scapy packet with optional TCP/UDP/ICMP layers.

        Returns:
            Protocol name string: TCP, UDP, ICMP, or Other.
        """
        if TCP in packet:
            return "TCP"
        if UDP in packet:
            return "UDP"
        if ICMP in packet:
            return "ICMP"
        return "Other"

    @staticmethod
    def _format_tcp_flags(tcp_layer: TCP) -> str:
        """
        Format active TCP flags into a compact string.

        Args:
            tcp_layer: Scapy TCP layer object.

        Returns:
            Comma-separated flag names (e.g. 'SYN, ACK').
        """
        flag_map = {
            "F": "FIN",
            "S": "SYN",
            "R": "RST",
            "P": "PSH",
            "A": "ACK",
            "U": "URG",
        }
        raw = str(tcp_layer.flags)
        active = [name for char, name in flag_map.items() if char in raw]
        return ", ".join(active) if active else str(tcp_layer.flags)

    @staticmethod
    def _icmp_type_name(icmp_type: int) -> str:
        """
        Map a common ICMP type code to a readable name.

        Args:
            icmp_type: Numeric ICMP type value.

        Returns:
            Human-readable ICMP type description.
        """
        names = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            8: "Echo Request",
            11: "Time Exceeded",
        }
        return names.get(icmp_type, f"Type {icmp_type}")

    @staticmethod
    def _build_layer_summary(packet: Packet) -> str:
        """
        Build an indented Scapy layer summary for the detail inspector.

        Args:
            packet: Full Scapy packet.

        Returns:
            Multi-line layer summary string.
        """
        lines = []
        for layer in packet.layers():
            layer_name = layer.__name__
            layer_obj = packet[layer]
            lines.append(f"  [{layer_name}] {layer_obj.summary()}")
        return "\n".join(lines)
