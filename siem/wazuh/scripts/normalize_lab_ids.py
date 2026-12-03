#!/usr/bin/env python3
"""Convert Lab IDS stdout into JSONL; all timestamps are analysis time, not PCAP time."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import re
import sys

FINDING = re.compile(
    r"^Possible SYN scan: source=(?P<source>[^,]+), "
    r"destination=(?P<destination>[^,]+), "
    r"unique_destination_ports=(?P<count>[0-9]+)$"
)


def parse_line(text, threshold, now=None):
    match = FINDING.fullmatch(text.strip())
    if not match:
        return None
    source = str(ipaddress.ip_address(match["source"]))
    destination = str(ipaddress.ip_address(match["destination"]))
    count = int(match["count"])
    if count < threshold:
        raise ValueError("finding count below the supplied threshold")
    return {
        "event": "possible_syn_scan",
        "source_ip": source,
        "destination_ip": destination,
        "unique_destination_ports": count,
        "threshold": threshold,
        "analysis_time_utc": now or datetime.now(timezone.utc).isoformat(),
        "data_origin": "lab_ids_stdout",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threshold", type=int, required=True)
    args = parser.parse_args()
    if args.threshold < 2:
        parser.error("--threshold must be >= 2")
    for line in sys.stdin:
        if not line.strip() or line.startswith("No SYN scan pattern"):
            continue
        try:
            record = parse_line(line, args.threshold)
        except ValueError as exc:
            parser.error(str(exc))
        if record is None:
            parser.error("unexpected Lab IDS output line")
        print(json.dumps(record, sort_keys=True))


if __name__ == "__main__":
    main()
