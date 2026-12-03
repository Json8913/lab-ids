#!/usr/bin/env bash
# Launch from the main lab-ids repository root. All data is synthetic or localhost.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
WAZUH="$ROOT/siem/wazuh"
mkdir -p "$WAZUH/lab-data"

python3 "$ROOT/make_sample_pcap.py"
python3 "$ROOT/detect_syn_scan.py" "$PWD/sample.pcap" --threshold 3 | \
  python3 "$WAZUH/scripts/normalize_lab_ids.py" --threshold 3 >> "$WAZUH/lab-data/lab-ids.jsonl"

echo "Wrote a normalized lab finding from the sample PCAP into lab-data/lab-ids.jsonl"
echo "Start Tiny Honeypot separately, with stdout appended to lab-data/tiny-honeypot.jsonl:"
echo "  python3 /path/to/tiny-honeypot/honeypot.py --host 127.0.0.1 --port 8080 >> '$WAZUH/lab-data/tiny-honeypot.jsonl'"
echo "  curl --noproxy '*' -s -o /dev/null http://127.0.0.1:8080/"
echo "  curl --noproxy '*' -s -o /dev/null -X POST -d 'username=demo&password=fictional-only' http://127.0.0.1:8080/session"
echo "Do not submit real credentials. Do not commit the generated logs."
