# NetScope Pro

**Professional cybersecurity desktop application** for real-time network packet capture, analysis, and export. Built with Python, Scapy, CustomTkinter, and Matplotlib.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Scapy](https://img.shields.io/badge/Scapy-2.5%2B-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## Features

| Feature | Description |
|---------|-------------|
| **Live Capture** | Capture TCP, UDP, and ICMP packets in real time via Scapy |
| **Interface Selection** | Choose a network adapter or use auto-detect |
| **Packet Table** | Searchable table with timestamp, IPs, protocol, and length |
| **Packet Inspector** | Click or double-click rows to view ports, TTL, flags, and layers |
| **Search & Filter** | Filter captured packets by IP, protocol, port, or timestamp |
| **Statistics** | Live counters and Matplotlib charts (bar + pie) |
| **CSV Export** | Export captured data with extended fields to timestamped CSV files |
| **Logging** | Daily log files in `logs/` |
| **Dark Theme** | Modern cybersecurity-focused UI |

---

## Project Structure

```
NetScope-Pro/
├── main.py              # Application entry point and main window
├── packet_sniffer.py    # Scapy-based packet capture engine
├── dashboard.py         # UI pages (Dashboard, Capture, Stats, Export)
├── utils.py             # Logging, interfaces, data models, CSV export
├── requirements.txt     # Python dependencies
├── run.bat              # Windows launcher (creates venv, installs deps)
├── .gitignore           # Git ignore rules
├── README.md            # This file
├── logs/                # Application log files (auto-created)
└── exports/             # CSV export output (auto-created)
```

---

## Requirements

- **Python 3.9+**
- **Administrator privileges** (Windows) or **root/sudo** (Linux/macOS) for packet capture
- **Npcap** (Windows) or **libpcap** (Linux/macOS) — required by Scapy

### Windows: Install Npcap

1. Download [Npcap](https://npcap.com/#download)
2. Install with **"WinPcap API-compatible Mode"** enabled
3. Run NetScope Pro as **Administrator**

### Linux

```bash
sudo apt install python3-pip libpcap-dev   # Debian/Ubuntu
pip install -r requirements.txt
sudo python main.py
```

### macOS

```bash
brew install libpcap
pip install -r requirements.txt
sudo python main.py
```

---

## Installation

```bash
# Navigate to the project directory
cd NetScope-Pro

# Create a virtual environment (recommended)
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Quick Start (Windows)

Right-click `run.bat` → **Run as administrator**. The script creates a virtual environment, installs dependencies, and launches the app.

---

## Usage

```bash
# Windows (run as Administrator)
python main.py

# Linux/macOS
sudo python main.py
```

### Navigation

| Page | Purpose |
|------|---------|
| **Dashboard** | Overview metrics and protocol distribution chart |
| **Live Capture** | Start/Stop/Clear capture, select interface, inspect packets |
| **Statistics** | Detailed protocol breakdown with pie and bar charts |
| **Export Data** | Export all captured packets to CSV |

### Live Capture Controls

- **Interface** — Select a network adapter before starting capture
- **Start** — Begin capturing TCP, UDP, and ICMP packets
- **Stop** — Halt packet capture
- **Clear** — Remove all captured packets and reset statistics
- **Search** — Filter the table by any field (IP, protocol, port, timestamp)
- **Packet Inspector** — Select a row to view full packet details

### Packet Inspector

The inspector panel shows:

- Timestamp, protocol, and packet length
- Source/destination IP and TTL
- TCP/UDP ports and TCP flags
- ICMP type and code
- Scapy layer summary

---

## Architecture

NetScope Pro uses an **object-oriented architecture**:

```
NetScopeProApp (main.py)
    ├── PacketSniffer (packet_sniffer.py)        — Background Scapy capture thread
    ├── NetworkInterfaceManager (utils.py)         — Interface discovery
    ├── PacketStatistics (utils.py)              — Protocol counters
    ├── CSVExporter (utils.py)                     — CSV file export
    ├── AppLogger (utils.py)                       — Centralized logging
    └── UI Pages (dashboard.py)
            ├── DashboardPage
            ├── LiveCapturePage + PacketDetailPanel
            ├── StatisticsPage
            └── ExportPage
```

- Packet capture runs on a **daemon thread** to keep the UI responsive
- UI updates are scheduled on the **main thread** every 500 ms
- Thread-safe packet storage uses a `threading.Lock`
- Maximum **10,000 packets** retained in memory (configurable in `main.py`)

---

## Export Format

CSV files are saved to `exports/` with columns:

| Column | Description |
|--------|-------------|
| Timestamp | Capture time (YYYY-MM-DD HH:MM:SS.mmm) |
| Source IP | Source IP address |
| Destination IP | Destination IP address |
| Protocol | TCP, UDP, or ICMP |
| Source Port | Source port (TCP/UDP) |
| Destination Port | Destination port (TCP/UDP) |
| TTL | IP time-to-live |
| Flags | TCP flags or ICMP type name |
| Packet Length | Total packet size in bytes |
| Info | Short packet summary |

---

## Logging

Logs are written to `logs/netscope_YYYYMMDD.log` with format:

```
2026-06-07 14:30:00 | INFO     | NetScopePro | Packet capture started
```

Log levels: `DEBUG`, `INFO`, `WARNING`, `ERROR`

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Permission denied | Run as Administrator (Windows) or with `sudo` (Linux/macOS) |
| No packets captured | Verify Npcap/libpcap is installed; check firewall settings |
| Interface error | Select a different adapter from the Interface dropdown |
| No interfaces listed | Install Npcap (Windows) or libpcap (Linux/macOS) |
| Import errors | Run `pip install -r requirements.txt` in your virtual environment |

---

## Security Notice

NetScope Pro is intended for **authorized network monitoring** on systems you own or have explicit permission to analyze. Capturing network traffic on networks without authorization may violate local laws and policies. Use responsibly.

---

## License

MIT License — free for educational and professional use.

---

## Author

NetScope Pro — Cybersecurity Network Analysis Tool
