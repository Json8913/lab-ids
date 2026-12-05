# Possible SYN scan in a sample capture

The sample generator creates three TCP SYN packets from `10.0.0.5` to `10.0.0.1` on ports 22, 80 and 443. It also adds a separate DNS query for `example.test`.

## Run the example

```sh
python3 -m pip install -r requirements.txt
python3 make_sample_pcap.py
python3 detect_syn_scan.py sample.pcap --threshold 3
```

At a threshold of three, the detector flags the source and destination pair. Repeated SYN packets to the same port count once, and the DNS packet does not count toward the threshold.

## Check the finding in Wireshark

Open `sample.pcap` and apply this display filter to isolate TCP connection attempts from the flagged source to the destination.

```text
ip.src == 10.0.0.5 && ip.dst == 10.0.0.1 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

Check the TCP destination port on each matching packet. The sample has one SYN each for ports 22, 80 and 443, so the expected CLI output is:

```text
Possible SYN scan: source=10.0.0.5, destination=10.0.0.1, unique_destination_ports=3
```

Run the same command with `--threshold 4` to check the boundary. The same three ports should produce no finding. In a real capture, check when the SYNs occurred and whether the traffic matches an approved scanner or expected application behaviour. The detector groups attempts across the whole capture, so separate legitimate connections can reach the threshold.

[Packet sequence](incident-timeline.md) · [Triage checklist](../triage-playbook.md) · [Risks to check](risk-register.md)
