#!/usr/bin/env python3
"""CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer."""
import argparse
import sys
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list


def protocol_name(packet):
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet:
        return "ICMP"
    return "Other"


def payload_preview(packet, limit=32):
    if Raw not in packet:
        return "No raw payload"
    data = bytes(packet[Raw].load)
    if not data:
        return "Empty payload"
    sample = data[:limit]
    readable = "".join(chr(x) if 32 <= x <= 126 else "." for x in sample)
    hexadecimal = sample.hex(" ")
    suffix = " ..." if len(data) > limit else ""
    return f"Text: {readable}{suffix} | Hex: {hexadecimal}{suffix}"


def display_packet(packet, number):
    if IP not in packet:
        return
    ip = packet[IP]
    print("\\n" + "=" * 68)
    print(f"Packet number    : {number}")
    print(f"Captured at      : {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}")
    print(f"Source IP        : {ip.src}")
    print(f"Destination IP   : {ip.dst}")
    print(f"Protocol         : {protocol_name(packet)}")
    print(f"Packet size      : {len(packet)} bytes")
    if TCP in packet:
        print(f"Source port      : {packet[TCP].sport}")
        print(f"Destination port : {packet[TCP].dport}")
    elif UDP in packet:
        print(f"Source port      : {packet[UDP].sport}")
        print(f"Destination port : {packet[UDP].dport}")
    elif ICMP in packet:
        print(f"ICMP type/code   : {packet[ICMP].type}/{packet[ICMP].code}")
    print(f"Payload preview  : {payload_preview(packet)}")
    print("=" * 68)


def main():
    parser = argparse.ArgumentParser(description="Capture and inspect IP packets with Scapy.")
    parser.add_argument("-c", "--count", type=int, default=20, help="number of packets (default: 20)")
    parser.add_argument("-i", "--interface", default=None, help="network interface name")
    parser.add_argument("-f", "--filter", default="ip", help='BPF filter (default: "ip")')
    parser.add_argument("--list-interfaces", action="store_true", help="list interfaces and exit")
    args = parser.parse_args()

    if args.list_interfaces:
        print("\\n".join(get_if_list()))
        return 0
    if args.count < 1:
        parser.error("--count must be at least 1")

    count = {"value": 0}

    def handle(packet):
        if IP in packet:
            count["value"] += 1
            display_packet(packet, count["value"])

    print("CODEALPHA - TASK 1: BASIC NETWORK SNIFFER")
    print(f"Packet limit: {args.count} | Filter: {args.filter}")
    print("Capturing IP packets visible to this computer. Press Ctrl+C to stop.")
    print("Use only on your own device/network or with explicit permission.")
    print("Payload preview is limited; encrypted HTTPS/TLS traffic is not decrypted.")

    try:
        sniff(iface=args.interface, filter=args.filter, prn=handle,
              count=args.count, store=False)
    except KeyboardInterrupt:
        print("\\nCapture stopped by user.")
    except PermissionError:
        print("\\nPermission denied. Run terminal as Administrator/root.")
        return 1
    except OSError as exc:
        print(f"\\nCapture error: {exc}")
        print("Check Npcap (Windows), libpcap (Linux/macOS), interface and filter.")
        return 1
    except Exception as exc:
        print(f"\\nUnexpected error: {exc}")
        return 1

    print(f"\\nCapture complete. IP packets displayed: {count['value']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
