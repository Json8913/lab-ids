import pytest

from scripts.normalize_alerts import parse_finding


def test_normalizes_synthetic_finding():
    result = parse_finding(
        "Possible SYN scan: source=10.0.0.5, destination=10.0.0.1, unique_destination_ports=3",
        threshold=3,
        observed_at="2026-01-01T00:00:00+00:00",
    )
    assert result["event"] == "possible_syn_scan"
    assert result["unique_destination_ports"] == 3
    assert result["analysis_time_utc"] == "2026-01-01T00:00:00+00:00"
    assert result["source_ip"] == "10.0.0.5"


def test_no_alert_returns_none():
    assert parse_finding("No SYN scan pattern met the configured threshold.", 3) is None


def test_rejects_inconsistent_count():
    with pytest.raises(ValueError, match="below"):
        parse_finding(
            "Possible SYN scan: source=10.0.0.5, destination=10.0.0.1, unique_destination_ports=2",
            3,
        )


def test_rejects_unknown_format():
    assert parse_finding("not a scan finding", 3) is None


def test_invalid_ip_is_rejected():
    with pytest.raises(ValueError):
        parse_finding(
            "Possible SYN scan: source=invalid, destination=10.0.0.1, unique_destination_ports=3",
            3,
        )
