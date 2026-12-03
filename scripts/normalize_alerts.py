#!/usr/bin/env python3
"""Convert Lab IDS stdout findings to JSONL for an explicitly configured SIEM pipeline.

Reads findings from stdin; generates analysis_time_utc, not packet/capture time.
Does not retain raw packet contents or claim to reconstruct missing metadata.
"""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import re
import sys

LINE = re.compile(
    r"^Possible SYN scan: source=(?P<src>[^,]+), "
    r"destination=(?P<dst>[^,]+), "
    r"unique_destination_ports=(?P<count>[0-9]+)$"
)


def parse_finding(line, threshold, observed_at=None):
    match = LINE.fullmatch(line.strip())
    if not match:
        return None
    source = str(ipaddress.ip_address(match["src"]))
    destination = str(ipaddress.ip_address(match["dst"]))
    count = int(match["count"])
    if count < threshold:
        raise ValueError("finding count is below the supplied detector threshold")
    timestamp = observed_at or datetime.now(timezone.utc).isoformat()
    return {
        "event": "possible_syn_scan",
        "source_ip": source,
        "destination_ip": destination,
        "unique_destination_ports": count,
        "threshold": threshold,
        "analysis_time_utc": timestamp,
        "data_origin": "lab_ids_stdout",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threshold", type=int, required=True,
                        help="the same --threshold passed to detect_syn_scan.py")
    args = parser.parse_args()
    if args.threshold < 2:
        parser.error("--threshold must be at least 2")
    for line in sys.stdin:
        if not line.strip() or line.startswith("No SYN scan pattern"):
            continue
        try:
            finding = parse_finding(line, args.threshold)
        except ValueError as exc:
            parser.error(str(exc))
        if finding is None:
            parser.error("unexpected input line; expected Lab IDS stdout finding")
        print(json.dumps(finding, sort_keys=True))


if __name__ == "__main__":
    main()
