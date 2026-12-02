# SEC-TOOL — C-Based SIEM, IDS & IPS Security Monitoring Application

A lightweight, functional **B.Tech Cybersecurity Training Project** built **100% in C** (`gcc` + Winsock2 + IP Helper API / Npcap + SQLite3) with an embedded 6-section Cyberpunk SOC Web Dashboard.

## Core Functionalities Implemented
1. **Network Monitoring**:
   - **Administrator Mode (Npcap Raw Capture)**: Dynamically loads `wpcap.dll` to capture live IPv4 packets (`TCP`, `UDP`, `ICMP`) directly from the active NIC (preferring physical Wi-Fi/Ethernet adapters over virtual ones).
   - **Standard User Mode (Windows Live Flow Monitor)**: Automatically falls back to Windows `iphlpapi` (`GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIcmpStatistics`) so live TCP/UDP/ICMP traffic on the laptop is captured immediately without requiring Npcap or Administrator privileges.
2. **Log Collection & Management**: Persists captured packets, security alerts, IPS blocklist entries, and audit logs into `sectool.db` (SQLite3).
3. **Threat Detection (IDS)**: Detects Port Scans, SYN Floods, Repeated Connection Attempts, ICMP Floods/Sweeps, and Stealth TCP Scans (Xmas/NULL/FIN).
4. **Event Correlation**: Sliding-window C correlation engine (e.g., **Rule IDS-101**: 8+ distinct destination ports from one source IP within 10 seconds generates a `HIGH` severity alert).
5. **Intrusion Prevention (IPS)**: Supports **IDS Passive Mode** (alert without blocking) and **IPS Active Drop Mode** (automatic IP blocking + Windows Defender Firewall `netsh advfirewall` rule creation, verification, and manual unblock).
6. **Security Dashboard (`SEC-TOOL`)**: 6-section Cyberpunk UI embedded in C string literals (`src/web_ui.c`) and served directly by the C HTTP server at `http://127.0.0.1:8080`.
7. **Security Reports & History**: Searchable SQLite logs, analytics charts, and CSV/Print report export.

---

## Project Structure (100% C Source)
- `include/sectool.h` — Shared structs, constants, and module APIs
- `src/main.c` — Application startup, subsystem initialization, and control loop
- `src/capture.c` — Dynamic Npcap (`wpcap.dll`) capture, `iphlpapi` live OS flow monitor, protocol parser, and Test Lab simulator
- `src/ids_correlator.c` — Sliding-window IDS & event correlation engine
- `src/ips.c` — IPS blocklist manager & Windows Firewall (`netsh`) controller
- `src/db.c` — SQLite3 storage, queries, and analytics aggregation
- `src/http_server.c` — Multi-threaded Winsock2 HTTP/1.1 REST API server
- `src/web_ui.c` — Embedded 6-section Cyberpunk Web Dashboard (HTML/CSS/JS stored in C literals)
- `src/utils.c` — Timestamp, JSON escaping, and IPv4 validation helpers
- `tools/traffic_gen.c` — Pure-C traffic & port scan test generator (`traffic_gen.exe`)
- `third_party/sqlite/` — Official SQLite3 C amalgamation (`sqlite3.c`, `sqlite3.h`)

---

## Laptop Requirements

### To Run (`sectool.exe`)
- **OS**: Windows 10 or Windows 11 (64-bit)
- **Web Browser**: Any modern browser (Edge, Chrome, Firefox) for `http://127.0.0.1:8080`
- **No external database/runtime needed**: SQLite3 is statically compiled inside `sectool.exe` (no Python, Node.js, or SQLite server install required)
- **Npcap + Administrator Rights** *(optional, recommended for full lab demo)*:
  - Standard User: Captures live OS TCP/UDP/ICMP flows (`iphlpapi`), runs Test Lab scenarios, and enforces logical IPS drops.
  - Administrator + Npcap: Enables raw wire-level packet sniffing and real Windows Defender Firewall `netsh advfirewall` block rules.

### To Compile from Source (`make`)
- **MinGW-w64 (`gcc` and `make`)** on Windows (e.g., WinLibs or MSYS2)

---

## Build & Run

```powershell
make
.\sectool.exe
```

> **Note on Windows Firewall & Raw Capture:** Run `sectool.exe` from an **Administrator** PowerShell/CMD terminal to enable raw Npcap capture and real `netsh advfirewall` OS firewall rules. As a standard user, SecTool still captures live OS traffic via `iphlpapi` and performs logical IPS drop tracking.

### Useful CLI Flags
- `.\sectool.exe --port 8080` — Change dashboard HTTP port (default: `8080`)
- `.\sectool.exe --db sectool.db` — Custom SQLite database path (default: `sectool.db`)
- `.\sectool.exe --iface Loopback` — Capture on a specific Npcap adapter (e.g., Loopback for `127.0.0.1` raw capture)
- `.\sectool.exe --ips` — Start directly in IPS Active Drop mode
- `.\sectool.exe --no-capture` — Skip Npcap / live capture initialization
- `.\sectool.exe --no-browser` — Start without auto-opening browser

---

## Testing & Report Screenshot Guide (10 Figures)

Run `.\traffic_gen.exe <target_ip> <scenario>` or use the **Controlled Test Lab** bar in the dashboard:
- `.\traffic_gen.exe 127.0.0.1 normal` — Sends TCP, UDP, and ICMP packets
- `.\traffic_gen.exe 127.0.0.1 portscan` — Probes 12 TCP ports to trigger `IDS-101`
- `.\traffic_gen.exe 127.0.0.1 synburst` — Sends 30 rapid TCP probes to trigger `IDS-102`
- `.\traffic_gen.exe 127.0.0.1 icmp` — Sends 18 ICMP Echo requests to trigger `IDS-104`

| Fig. | Section / Screen | What to Capture |
|---|---|---|
| Fig. 1 | Terminal Startup | `make` compilation + `.\sectool.exe` initialization banner |
| Fig. 2 | `01. Dashboard` | Total packets, throughput, active threats, protocol bars, Threat Correlation Console |
| Fig. 3 | `02. Network Monitor` | Live TCP/UDP/ICMP packets with Source/Dest IP & ports |
| Fig. 4 | `03. IDS Monitor` | Port scan & threat alerts with rule ID, severity, description |
| Fig. 5 | Port Scan Test | `traffic_gen.exe` (or Nmap) output alongside `IDS-101` alert |
| Fig. 6 | IPS Active Mode | `IPS ACTIVE DROP` badge + automatic blocking action |
| Fig. 7 | `04. IPS Blocklist` | Blocked IP, reason, timestamp, firewall status, Verify & Unblock buttons |
| Fig. 8 | SQLite Database | `sqlite3.exe sectool.db` output or Section 05 DB Status cards |
| Fig. 9 | `05. Security Logs` | Historical event records with timestamps, types, severity, source IP |
| Fig. 10 | `06. Analytics & Reports` | Top active IPs, threat severity stats, traffic trend chart |
