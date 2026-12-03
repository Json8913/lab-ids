import sys
from unittest.mock import patch

import pytest
from scapy.all import IP, TCP, UDP, IPv6

import detect_syn_scan as ids


def syn(source, destination, port):
    return IP(src=source, dst=destination) / TCP(sport=40000, dport=port, flags="S")


def run_detector(monkeypatch, capsys, packets, threshold=3):
    monkeypatch.setattr(ids, "rdpcap", lambda _: packets)
    with patch.object(sys, "argv", ["detect_syn_scan.py", "synthetic.pcap", "--threshold", str(threshold)]):
        ids.main()
    return capsys.readouterr().out


def test_unique_ports_trigger_alert(monkeypatch, capsys):
    packets = [syn("10.0.0.5", "10.0.0.10", p) for p in (22, 80, 443)]
    result = run_detector(monkeypatch, capsys, packets)
    assert "source=10.0.0.5" in result
    assert "destination=10.0.0.10" in result
    assert "unique_destination_ports=3" in result


def test_duplicate_syn_packets_do_not_inflate_count(monkeypatch, capsys):
    packets = [syn("10.0.0.5", "10.0.0.10", 22) for _ in range(5)]
    assert "No SYN scan pattern" in run_detector(monkeypatch, capsys, packets)


def test_different_destinations_are_counted_separately(monkeypatch, capsys):
    packets = [syn("10.0.0.5", dst, port) for dst in ("10.0.0.10", "10.0.0.11") for port in (22, 80)]
    assert "No SYN scan pattern" in run_detector(monkeypatch, capsys, packets)


def test_ack_and_udp_do_not_trigger(monkeypatch, capsys):
    packets = [IP(src="10.0.0.5", dst="10.0.0.10") / TCP(dport=22, flags="SA"),
               IP(src="10.0.0.5", dst="10.0.0.10") / UDP(dport=80)]
    assert "No SYN scan pattern" in run_detector(monkeypatch, capsys, packets, threshold=2)


def test_ipv6_synthetic_packets(monkeypatch, capsys):
    packets = [IPv6(src="2001:db8::5", dst="2001:db8::10") / TCP(dport=p, flags="S") for p in (22, 80, 443)]
    result = run_detector(monkeypatch, capsys, packets)
    assert "source=2001:db8::5" in result


def test_invalid_threshold(monkeypatch):
    with patch.object(sys, "argv", ["detect_syn_scan.py", "dummy.pcap", "--threshold", "1"]):
        with pytest.raises(SystemExit) as error:
            ids.main()
    assert error.value.code == 2
