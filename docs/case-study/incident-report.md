# Possible SYN scan in a sample capture

The sample generator creates three TCP SYN packets from `10.0.0.5` to `10.0.0.1` on ports 22, 80 and 443. It also adds a separate DNS query for `example.test`.

## Run the example

```sh
python3 -m pip install -r requirements.txt
python3 make_sample_pcap.py
python3 detect_syn_scan.py sample.pcap --threshold 3
```

At a threshold of three, the detector flags the source and destination pair. Repeated SYN packets to the same port count once, and the DNS packet does not count toward the threshold.

[Packet sequence](incident-timeline.md) · [Triage checklist](../triage-playbook.md) · [Risks to check](risk-register.md)
