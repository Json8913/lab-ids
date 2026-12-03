#!/usr/bin/env python3
"""Flag possible SYN scans in an authorised saved PCAP file."""

import argparse
from collections import defaultdict

from scapy.all import IP, IPv6, TCP, rdpcap


def packet_addresses(packet) -> tuple[str, str] | None:
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", help="path to a saved PCAP or PCAPNG file")
    parser.add_argument("--threshold", type=int, default=20,
                        help="unique destination ports from one source to one destination (default: 20)")
    args = parser.parse_args()
    if args.threshold < 2:
        parser.error("threshold must be at least 2")

    ports_by_flow = defaultdict(set)
    for packet in rdpcap(args.pcap):
        if TCP not in packet:
            continue
        addresses = packet_addresses(packet)
        if not addresses:
            continue
        flags = int(packet[TCP].flags)
        # SYN set, ACK clear: a connection initiation, not a completed handshake.
        if flags & 0x02 and not flags & 0x10:
            source, destination = addresses
            ports_by_flow[(source, destination)].add(int(packet[TCP].dport))

    findings = [(source, destination, len(ports))
                for (source, destination), ports in ports_by_flow.items()
                if len(ports) >= args.threshold]
    if not findings:
        print("No SYN scan pattern met the configured threshold.")
        return

    for source, destination, port_count in sorted(
        findings, key=lambda item: (-item[2], item[0], item[1])
    ):
        print(
            "Possible SYN scan: "
            f"source={source}, destination={destination}, "
            f"unique_destination_ports={port_count}"
        )


if __name__ == "__main__":
    main()
