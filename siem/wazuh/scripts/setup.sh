#!/usr/bin/env bash
# Local-only Wazuh v4.14.7 lab. Review upstream credentials before use.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STACK="$HERE/.wazuh-stack"
LAB_INPUT_DIR="$HERE/lab-data"
export LAB_INPUT_DIR

command -v git >/dev/null || { echo "git required" >&2; exit 1; }
command -v docker >/dev/null || { echo "Docker Compose required" >&2; exit 1; }
docker compose version >/dev/null || { echo "Docker Compose plugin required" >&2; exit 1; }
mkdir -p "$LAB_INPUT_DIR"
touch "$LAB_INPUT_DIR/lab-ids.jsonl" "$LAB_INPUT_DIR/tiny-honeypot.jsonl"

if [[ ! -f "$STACK/single-node/docker-compose.yml" ]]; then
  git clone --depth 1 --branch v4.14.7 https://github.com/wazuh/wazuh-docker.git "$STACK"
fi
test "$(git -C "$STACK" describe --tags --exact-match 2>/dev/null)" = "v4.14.7" || {
  echo "Expected pinned Wazuh docker tag v4.14.7" >&2
  exit 1
}
cp "$HERE/docker-compose.lab.yml" "$STACK/single-node/docker-compose.lab.yml"

python3 - "$STACK/single-node/docker-compose.yml" "$STACK/single-node/config/wazuh_cluster/wazuh_manager.conf" "$HERE/config/ossec-localfiles.xml" <<'PY'
from pathlib import Path
import sys
compose, ossec, addon = map(Path, sys.argv[1:])
text = compose.read_text()
# Enforce loopback bindings for the exposed upstream services. This is a lab
# hardening step, not a replacement for isolated VM/container firewalling.
pairs = {
    '"1514:1514"':'"127.0.0.1:1514:1514"',
    '"1515:1515"':'"127.0.0.1:1515:1515"',
    '"514:514/udp"':'"127.0.0.1:514:514/udp"',
    '"55000:55000"':'"127.0.0.1:55000:55000"',
    '"9200:9200"':'"127.0.0.1:9200:9200"',
    '- 443:5601':'- "127.0.0.1:8443:5601"',
}
for before, after in pairs.items():
    if before not in text and after not in text:
        raise SystemExit(f"Unexpected upstream Compose format: {before}")
    text = text.replace(before, after)
compose.write_text(text)
manager_conf = ossec.read_text()
block = addon.read_text().strip()
marker = "<location>/lab-input/lab-ids.jsonl</location>"
if marker not in manager_conf:
    ossec.write_text(manager_conf.rstrip() + "\n\n" + block + "\n")
PY

cd "$STACK/single-node"
echo "Generating upstream lab certificates (self-signed)..."
docker compose -f generate-indexer-certs.yml run --rm generator
echo "Starting the pinned Wazuh single-node stack..."
docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d
echo "Installing lab-only custom rules..."
docker compose -f docker-compose.yml -f docker-compose.lab.yml cp \
  "$HERE/config/local_rules.xml" wazuh.manager:/var/ossec/etc/rules/100600_lab_rules.xml
docker compose -f docker-compose.yml -f docker-compose.lab.yml restart wazuh.manager

echo "Dashboard: https://localhost:8443"
echo "IMPORTANT: Official upstream example credentials must be rotated before any nonisolated use."
echo "Wazuh may need startup time; validate with docker compose ps and wazuh-logtest."
