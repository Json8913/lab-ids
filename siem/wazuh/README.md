# Wazuh SIEM Lab, Lab IDS + Tiny HTTP Honeypot

This lab configuration sends Lab IDS findings and Tiny Honeypot request logs to Wazuh.

## Architecture

```text
synthetic PCAP → Lab IDS CLI stdout → normalizer → lab-ids.jsonl ────────┐
                                                                         │
local fictional HTTP decoy → honeypot stdout → tiny-honeypot.jsonl ───────┤
                                                                         ▼
                                               Wazuh manager localfile JSON
                                                                         ▼
                                            Built-in JSON decoder + lab rules
                                                                         ▼
                                              Wazuh indexer (OpenSearch)
                                                                         ▼
                                            Wazuh Dashboard / custom panels
```

The manager reads the two JSONL files from a **read-only bind mount**, while the two applications remain separate and unmodified. The script `normalize_lab_ids.py` adds `analysis_time_utc` at conversion time; this is not packet capture time. The honeypot already emits JSON including `time`, `event`, `source_ip`, `source_port`, `method`, `path`, and `body_bytes` with its default local logger.

## Contents

| File | Purpose |
| --- | --- |
| [docker-compose.lab.yml](docker-compose.lab.yml) | Official single-node manager overlay mounting two JSONL files |
| [setup.sh](scripts/setup.sh) | Pinned upstream Docker setup and localhost port bindings |
| [ossec-localfiles.xml](config/ossec-localfiles.xml) | Manager JSON log readers for both streams |
| [local_rules.xml](config/local_rules.xml) | Wazuh alerts 100601, 100602 and 100603 |
| [normalize_lab_ids.py](scripts/normalize_lab_ids.py) | Converts existing textual Lab IDS findings to JSONL |
| [lab-events.sh](scripts/lab-events.sh) | Generates local sample IDS data; prints safe honeypot commands |
| [overview.json](dashboards/overview.json) | Four-panel dashboard **blueprint**, not a ready-importable saved object |
| [test_lab_pipeline.py](tests/test_lab_pipeline.py) | Local offline tests for XML, event normalization and dashboard structure |

## Requirements

- A dedicated, isolated Linux VM (preferred) or Docker host that you control; Docker Engine and Compose v2, Git, Bash, Python 3.
- Enough CPU, storage, and memory for a multi-service Wazuh stack; check Wazuh's current Docker hardware requirements before allocating a VM.
- Network access to download official pinned Wazuh Docker images. Do not expose lab services publicly.
- The Wazuh installer expects the upstream `v4.14.7` Docker repository layout. This is a **pin for reproducibility**, not an assertion that it is the newest Wazuh release.
- A separate local checkout of `Json8913/tiny-honeypot` if you want genuine honeypot event records.

### Security boundary

The upstream Docker example contains **documented default credentials** and self-signed lab certificates. The setup script rewrites declared published ports to `127.0.0.1` (dashboard port `8443`) and uses a read-only input mount. Still use a dedicated isolated VM and **rotate Wazuh indexer/dashboard/API passwords before connecting anything outside the VM**. Never put real secrets, raw captures, real account credentials, or personal data into this demo.

The Wazuh Git checkout and JSONL outputs are ignored by Git. Do not expose `1514`, `1515`, `514/udp`, `55000`, `9200` or `8443` to an untrusted network.

## Step 1, Local static validation

From the Lab IDS repository root:

```sh
python3 -m unittest discover -s siem/wazuh/tests -p 'test_*.py' -v
bash -n siem/wazuh/scripts/setup.sh
bash -n siem/wazuh/scripts/lab-events.sh
```

GitHub Actions runs these static checks.

## Step 2, Start the isolated Wazuh stack

Inspect [setup.sh](scripts/setup.sh) and the official upstream Compose file before starting containers. From the Lab IDS repository root:

```sh
bash siem/wazuh/scripts/setup.sh
```

This clones official `wazuh/wazuh-docker` at tag `v4.14.7`, generates test certificates, appends two JSON log readers to the supplied manager configuration, adds a manager read-only lab data mount, starts the upstream services, copies the custom rules into the manager and restarts it.

Inspect stack health from the repo root:

```sh
cd siem/wazuh/.wazuh-stack/single-node
export LAB_INPUT_DIR="$(cd ../../lab-data && pwd)"
docker compose -f docker-compose.yml -f docker-compose.lab.yml ps
docker compose -f docker-compose.yml -f docker-compose.lab.yml logs --tail=100 wazuh.manager
```

Access **https://localhost:8443** from the same host only. Self-signed certificates generate a browser warning. Rotate the official example credentials before broader lab integration. If using a VM, use a controlled SSH tunnel rather than exposing the dashboard port.

```sh
# Example from your own workstation if VM SSH is configured:
ssh -L 8443:127.0.0.1:8443 YOUR_VM_USER@YOUR_VM_IP
```

### Upgrade and reset boundaries

Upstream container internals change between releases. This automation is pinned and should be audited before upgrading. Stop containers with the corresponding Compose files. **Do not use `docker compose down -v`** unless you intentionally want to delete persistent stack data.

## Step 3, Generate the actual Lab IDS event

Install the Lab IDS dependencies and run:

```sh
python3 -m pip install -r requirements.txt
bash siem/wazuh/scripts/lab-events.sh
```

The script generates `sample.pcap` from synthetic packets and pipes detector stdout through the normalizer into `siem/wazuh/lab-data/lab-ids.jsonl`. It does not send any packets. The normalizer writes JSONL with source and destination IPs, port count and analysis time.

The Wazuh rule matches the normalised finding.

## Step 4, Generate localhost honeypot events

From a second, local checkout of `tiny-honeypot`, keep the decoy bound to loopback. Replace `/path/to/lab-ids` with the absolute location of your Lab IDS checkout.

```sh
python3 honeypot.py --host 127.0.0.1 --port 8080 >> /path/to/lab-ids/siem/wazuh/lab-data/tiny-honeypot.jsonl
```

From another local terminal:

```sh
curl --noproxy '*' -s -o /dev/null http://127.0.0.1:8080/
curl --noproxy '*' -s -o /dev/null -X POST \
  -d 'username=demo&password=fictional-only' http://127.0.0.1:8080/session
```

**Never enter real usernames or passwords.** The honeypot records metadata, not submitted credentials. Verify the output manually and redact source addresses before sharing.

## Step 5, Validate rules and event ingestion

Custom rules use Wazuh's built-in **JSON** decoder, so no proprietary custom decoder is required for these JSONL files. They are informational/anomaly leads.

| Rule ID | Conditions | Level | Interpretation |
| --- | --- | --- | --- |
| `100601` | `event=possible_syn_scan`, `data_origin=lab_ids_stdout` | 7 | Offline detector raised a threshold finding; maps conceptually to ATT&CK T1046 |
| `100602` | `event=http_request`, `method=GET`, `path=/` | 3 | Decoy landing page observed |
| `100603` | `event=http_request`, `method=POST`, `path=/session` | 5 | Decoy form POST |

Test one **real generated** JSON line using the Wazuh log test tool, then inspect the reported decoder and rule IDs:

```sh
cd siem/wazuh/.wazuh-stack/single-node
export LAB_INPUT_DIR="$(cd ../../lab-data && pwd)"
docker compose -f docker-compose.yml -f docker-compose.lab.yml \
  exec -T wazuh.manager /var/ossec/bin/wazuh-logtest < ../../lab-data/lab-ids.jsonl
```

For a multi-line file, feed one JSON object at a time; the command above is intended for the first smoke test. Review the manager's alert stream after log collection:

```sh
docker compose -f docker-compose.yml -f docker-compose.lab.yml \
  exec -T wazuh.manager sh -c 'tail -n 40 /var/ossec/logs/alerts/alerts.json'
```

If nothing appears, inspect the manager log, verify the read-only bind path, permissions and Wazuh JSON decoder field names. Wazuh's minimum alert level and indexing latency can affect visibility.

## Step 6, Dashboard blueprint

The [dashboard blueprint](dashboards/overview.json) defines four panels. Use it as a guide to create the panels manually.

In Wazuh Dashboard, use **Explore → Visualize** / dashboard management (menu labels may vary by version). Select index pattern `wazuh-alerts-*`, then create:

| Panel | Suggested search/filter | Display |
| --- | --- | --- |
| Lab IDS findings over time | `rule.id:100601` | Count by `timestamp` |
| Honeypot requests by method/path | `rule.id:(100602 or 100603)` | Table by `data.method` and `data.path` |
| Rule distribution | `rule.id:(100601 or 100602 or 100603)` | Count by `rule.description` |
| Recent security events | Same rule ID filter | Table: time, rule ID, level, source and path |

Create a dashboard named **Local Security Events** and add those four saved visualizations. Check field mappings in your installed version: Wazuh commonly prefixes decoded custom fields with `data.`. Save a genuine screenshot after the panels contain real local test alerts.

## References

- [Official Wazuh single-node Docker instructions](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)
- [Wazuh JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html)
- [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh custom dashboards](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/creating-custom-dashboards.html)
- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/)
