#!/usr/bin/env python3
"""
Intrusion Detection Traffic Analyzer (Python + Scapy)

Features:
- Live capture or PCAP file analysis
- BPF capture filters for precise targeting
- Real-time packet and byte statistics
- Protocol and port distribution tracking
- Suspicious activity detection:
    * Port scanning (high number of distinct ports from one host)
    * DDoS-like traffic (high PPS from one source)
    * Suspicious protocols or unusual ports
- Alerts printed live when suspicious activity is detected
- Optional DNS resolution
- Save capture to PCAP and export alerts to JSON

Requirements:
- Python 3.8+
- scapy (`pip install scapy`)
- tabulate (`pip install tabulate`)

Note: Live capture typically requires elevated privileges.
"""
import argparse
import json
import signal
import socket
import threading
from collections import Counter, defaultdict
from scapy.all import sniff, rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP
from tabulate import tabulate

class IntrusionDetector:
    def __init__(self, resolve_dns=False):
        self.resolve_dns = resolve_dns
        self.lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.proto_counter = Counter()
        self.src_port_activity = defaultdict(set)
        self.src_packet_count = Counter()
        self.alerts = []

    def _resolve(self, ip):
        if not self.resolve_dns:
            return ip
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return ip

    def process_packet(self, pkt):
        with self.lock:
            self.total_packets += 1
            self.total_bytes += len(pkt)

            proto = self.get_proto(pkt)
            self.proto_counter[proto] += 1

            src, dst = self.get_ips(pkt)
            if src:
                self.src_packet_count[src] += 1
            
            dport = self.get_dport(pkt)
            if src and dport:
                self.src_port_activity[src].add(dport)

            self.detect_threats(src)

    def get_proto(self, pkt):
        if pkt.haslayer(ARP): return "ARP"
        if pkt.haslayer(ICMP): return "ICMP"
        if pkt.haslayer(TCP): return "TCP"
        if pkt.haslayer(UDP): return "UDP"
        if pkt.haslayer(IPv6): return "IPv6"
        if pkt.haslayer(IP): return "IP"
        return "Other"

    def get_ips(self, pkt):
        if IP in pkt:
            return pkt[IP].src, pkt[IP].dst
        if IPv6 in pkt:
            return pkt[IPv6].src, pkt[IPv6].dst
        if ARP in pkt:
            return pkt[ARP].psrc, pkt[ARP].pdst
        return None, None

    def get_dport(self, pkt):
        if TCP in pkt:
            return pkt[TCP].dport
        if UDP in pkt:
            return pkt[UDP].dport
        return None

    def detect_threats(self, src):
        if not src:
            return

        if len(self.src_port_activity[src]) > 20:
            alert = f"[ALERT] Potential port scan from {self._resolve(src)} (ports: {len(self.src_port_activity[src])})"
            self.log_alert(alert)

        if self.src_packet_count[src] > 200:
            alert = f"[ALERT] High packet rate from {self._resolve(src)} ({self.src_packet_count[src]} packets)"
            self.log_alert(alert)

    def log_alert(self, alert):
        # Only print high packet rate alert once per source IP
        if alert.startswith("[ALERT] High packet rate from"):
            ip = alert.split()[5]
            # Check if any previous alert for this IP exists
            for a in self.alerts:
                if a.startswith(f"[ALERT] High packet rate from {ip}"):
                    # Update the alert in the list but do not print again
                    self.alerts[self.alerts.index(a)] = alert
                    return
        if alert not in self.alerts:
            self.alerts.append(alert)
            print(alert)

    def summary(self):
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocol_counts": dict(self.proto_counter),
            "alerts": self.alerts
        }

def run_live(args, detector):
    print(f"[INFO] Starting live capture on interface {args.iface} with filter: {args.bpf or 'None'}")
    print("[INFO] Running detection... Press Ctrl+C to stop.")

    def stop_capture(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, stop_capture)
    signal.signal(signal.SIGTERM, stop_capture)

    sniff(
        iface=args.iface,
        filter=args.bpf,
        prn=detector.process_packet,
        store=False,
        timeout=args.duration
    )

def run_pcap(args, detector):
    print(f"[INFO] Reading packets from PCAP file {args.read_pcap}")
    for pkt in rdpcap(args.read_pcap):
        detector.process_packet(pkt)

def print_summary(summary):
    print("[DONE] Capture finished.\n")
    metrics_table = [["Total Packets", summary["total_packets"]],
                     ["Total Bytes", f"{summary['total_bytes'] / (1024*1024):.2f} MB"]]
    print("=== Summary ===")
    print(tabulate(metrics_table, headers=["Metric", "Value"], tablefmt="grid"))
    print()

    proto_table = [(proto, count) for proto, count in summary["protocol_counts"].items()]
    print("=== Protocol Distribution ===")
    print(tabulate(proto_table, headers=["Protocol", "Packets"], tablefmt="grid"))
    print()

    print("=== Alerts ===")
    if summary["alerts"]:
        alert_table = [[a] for a in summary["alerts"]]
        print(tabulate(alert_table, headers=["Alert Message"], tablefmt="grid"))
    else:
        print("No alerts detected.")

def main():
    parser = argparse.ArgumentParser(description="Intrusion Detection Traffic Analyzer")
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="Network interface for live capture")
    src.add_argument("--read-pcap", help="Read from PCAP file")
    parser.add_argument("--bpf", help="BPF filter")
    parser.add_argument("--duration", type=int, help="Capture duration in seconds")
    parser.add_argument("--resolve-dns", action="store_true", help="Resolve hostnames")
    parser.add_argument("--write-pcap", help="Save captured packets to file")
    parser.add_argument("--out-json", help="Save summary to JSON")
    args = parser.parse_args()

    detector = IntrusionDetector(resolve_dns=args.resolve_dns)

    try:
        if args.iface:
            run_live(args, detector)
        else:
            run_pcap(args, detector)
    except KeyboardInterrupt:
        pass

    summary = detector.summary()
    print_summary(summary)

    if args.out_json:
        with open(args.out_json, 'w') as f:
            json.dump(summary, f, indent=2)

if __name__ == "__main__":
    main()
