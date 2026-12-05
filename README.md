# Lab IDS

I built this Python tool to flag possible TCP SYN scans in saved packet captures. It counts unique destination ports for each source and destination pair. Use captures you have permission to inspect.

## Run it

```sh
python3 -m pip install -r requirements.txt
python3 make_sample_pcap.py
python3 detect_syn_scan.py sample.pcap --threshold 3
```

Run `python3 gui.py` to open a capture in the desktop app.

## Example

![SYN finding from a generated PCAP](screenshots/ids-demo.png)

See the [triage checklist](docs/triage-playbook.md) and [detection rules](docs/detection-rules.md) for follow-up analysis.

## What the detector counts

The threshold applies to the whole capture. Repeated SYNs to one port count once. Connections spread over a long capture can still trigger a finding, so check the timestamps before deciding whether it looks like a scan. The case study below shows how to check the sample in Wireshark.

[Case study](docs/case-study/incident-report.md) · [Wazuh lab setup](siem/wazuh/README.md)
