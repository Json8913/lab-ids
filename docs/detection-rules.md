# Detection Engineering: Sigma and Suricata Lab Rules

## Rule inventory

| Rule | Input | Detection intent | ATT&CK mapping |
| --- | --- | --- | --- |
| [Lab IDS normalized SYN findings](../rules/sigma/lab-ids-syn-unique-ports.yml) | JSONL from `scripts/normalize_alerts.py` | Alert when existing Lab IDS reports at least 3 unique ports | T1046, Network Service Discovery (possible mapping) |
| [Tiny honeypot session POST](../rules/sigma/tiny-honeypot-session-post.yml) | Raw `tiny-honeypot` JSONL `http_request` events | Flag POST to `/session` | |
| [Suricata SYN activity](../rules/suricata/lab-syn-activity.rules) | PCAP, monitored by Suricata | 3 SYN packets from one source to one destination in 60 seconds | T1046, possible mapping |
| [Suricata honeypot POST](../rules/suricata/lab-honeypot-http.rules) | Decoy HTTP traffic to port 8080 | Observe request to fictional `/session` endpoint | No technique assigned |

## Reproduce the Lab IDS input

From the root of `lab-ids`, with dependencies installed:

```sh
python3 -m pip install -r requirements.txt
python3 make_sample_pcap.py
python3 detect_syn_scan.py sample.pcap --threshold 3
python3 detect_syn_scan.py sample.pcap --threshold 3 | python3 scripts/normalize_alerts.py --threshold 3 > lab-ids-events.jsonl
cat lab-ids-events.jsonl
```

The normalizer's `analysis_time_utc` is the time the JSONL record is constructed. It is **not** a packet timestamp. `threshold` must match the detector invocation; the original plain-text output does not encode the threshold. The converter never reads a live interface.

## Sigma integration

Sigma rules are compiled for a specific backend. To use the normalized rule, ingest the generated JSONL in your SIEM, preserve the documented field names and numerical type for `unique_destination_ports`, and map the Sigma custom logsource `category: application, product: lab_ids` to that index. For the honeypot rule, ingest its actual JSONL records with `event`, `method`, and `path` unchanged and map the custom `tiny_honeypot` product.

Some Sigma backends require explicit field-name or logsource pipelines. In particular, the Lab IDS Sigma rule will **not** match the detector's original plain-text output unless it is normalized. A Sigma rule matching an emitted finding is not independent raw-PCAP scan detection.

To validate using a compatible Sigma validator, install your chosen maintained Sigma tooling and run its rule validation against the two `.yml` files.

## Suricata syntax and safe replay

Suricata 8.x-compatible rules use `detection_filter` with `track by_both` to group a source/destination **host pair**. Unlike Lab IDS, the Suricata rule **counts SYN packets, not unique destination ports**. Repeated SYNs to one port can satisfy the Suricata threshold. The rules do not implement the detector's offline, unbounded distinct-port model. The 60-second window is a deliberate lab approximation; a capture replay and its timestamps can change the outcome.

Use your existing Suricata configuration in an isolated environment. Ensure `HOME_NET` covers the fictional `10.0.0.0/24` addresses before replay; do not modify production configuration.

```sh
suricata --build-info
suricata -T -c /etc/suricata/suricata.yaml -S rules/suricata/lab-syn-activity.rules
mkdir -p suricata-lab-output
suricata -r sample.pcap -c /etc/suricata/suricata.yaml -S rules/suricata/lab-syn-activity.rules -l suricata-lab-output
```

Test the HTTP rule with a separate capture of a local POST to the decoy.

## References

- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/)
- [Sigma rules specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
- [Sigma modifiers](https://sigmahq.io/docs/basics/modifiers.html)
- [Suricata thresholding](https://docs.suricata.io/en/suricata-8.0.8/rules/thresholding.html)
- [Suricata HTTP keywords](https://docs.suricata.io/en/suricata-8.0.8/rules/http-keywords.html)
