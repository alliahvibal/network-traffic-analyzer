# Intrusion Detection Traffic Analyzer

**A Python tool for real-time network traffic analysis and intrusion detection.**



## 🚀 Features

- Live capture from a network interface or analysis of PCAP files
- BPF capture filters for targeted packet collection
- Real-time packet and byte statistics
- Protocol and port distribution tracking
- Suspicious activity detection:
  - Port scanning (high number of distinct ports from one host)
  - DDoS-like traffic (high PPS from one source)
  - Suspicious protocols or unusual ports
- Alerts printed live when suspicious activity is detected
- Optional DNS resolution for IPs
- Save capture to PCAP and export alerts to JSON



## 📦 Requirements

- Python 3.8+
- scapy (`pip install scapy`)
- tabulate (`pip install tabulate`)



## 🛠️ Installation

You can set up and run the analyzer using your terminal or command prompt.

1. (Recommended) Create a virtual environment:
   - **Windows (PowerShell/Terminal):**
     ```powershell
     python -m venv .venv
     .venv\Scripts\Activate.ps1
     ```
   - **Windows (CMD):**
     ```cmd
     python -m venv .venv
     .venv\Scripts\activate.bat
     ```
   - **Linux/macOS (Terminal):**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```
2. Install dependencies (in your terminal):
   - The recommended way is to use `requirements.txt`:
     ```bash
     pip install -r requirements.txt
     ```
   - If you do not have a requirements.txt, install manually:
     ```bash
     pip install scapy tabulate
     ```



## 💻 Usage

To run the analyzer, open your terminal or command prompt, navigate to your project folder, and use one of the following commands:

- **Windows (PowerShell/Terminal):**
  ```powershell
  .venv\Scripts\python.exe network_traffic_analyzer.py --iface Ethernet --duration 30
  ```
- **Windows (CMD):**
  ```cmd
  .venv\Scripts\python.exe network_traffic_analyzer.py --iface Ethernet --duration 30
  ```
- **Linux/macOS (Terminal):**
  ```bash
  python network_traffic_analyzer.py --iface eth0 --duration 30
  ```

### Arguments

- `--iface` : Network interface for live capture (required for live mode)
- `--read-pcap` : Analyze packets from a PCAP file
- `--bpf` : BPF filter for packet capture (optional)
- `--duration` : Capture duration in seconds (optional)
- `--resolve-dns` : Resolve IPs to hostnames (optional)
- `--write-pcap` : Save captured packets to a PCAP file (optional)
- `--out-json` : Save summary and alerts to a JSON file (optional)



## 📊 Example Output

```
[ALERT] Potential port scan from 192.168.1.100 (ports: 25)
[ALERT] High packet rate from 192.168.1.100 (250 packets)

=== Summary ===
+----------------+----------+
| Metric         | Value    |
+----------------+----------+
| Total Packets  | 500      |
| Total Bytes    | 1.23 MB  |
+----------------+----------+

=== Protocol Distribution ===
+----------+---------+
| Protocol | Packets |
+----------+---------+
| TCP      | 400     |
| UDP      | 80      |
| ICMP     | 20      |
| ARP      | 0       |
+----------+---------+

=== Alerts ===
+-----------------------------------------------+
| Alert Message                                 |
+-----------------------------------------------+
| [ALERT] Potential port scan from ...          |
| [ALERT] High packet rate from ...             |
+-----------------------------------------------+
```



## 📝 Troubleshooting

- **Permission denied / no packets captured:** Run as administrator/root for live capture.
- **Interface not found:** Use the correct interface name. List interfaces with:
  - PowerShell: `Get-NetAdapter | Select Name`
  - Scapy: `python -c "from scapy.all import show_interfaces; show_interfaces()"`
- **No alerts detected:** Try increasing traffic or using a PCAP file with known suspicious activity.



## 📚 How It Works

1. Captures packets from the specified interface or PCAP file.
2. Analyzes traffic for suspicious activity and prints alerts live.
3. Prints a summary table and protocol distribution at the end.



## 🤝 Contributing

Pull requests and suggestions are welcome! Please open an issue for major changes.
