import importlib.util
import json
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("normalize_lab_ids", ROOT / "scripts" / "normalize_lab_ids.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class TestLabPipeline(unittest.TestCase):
    def test_normalizes_synthetic_finding(self):
        data = mod.parse_line(
            "Possible SYN scan: source=10.0.0.5, destination=10.0.0.1, unique_destination_ports=3",
            3, now="2026-01-01T00:00:00+00:00"
        )
        self.assertEqual(data["data_origin"], "lab_ids_stdout")
        self.assertEqual(data["unique_destination_ports"], 3)
        json.dumps(data)

    def test_no_finding(self):
        self.assertIsNone(mod.parse_line("No SYN scan pattern met the configured threshold.", 3))

    def test_threshold_guard(self):
        with self.assertRaises(ValueError):
            mod.parse_line(
                "Possible SYN scan: source=10.0.0.5, destination=10.0.0.1, unique_destination_ports=2", 3
            )

    def test_wazuh_config_xml(self):
        localfiles = ET.parse(ROOT / "config" / "ossec-localfiles.xml")
        self.assertEqual(len(localfiles.findall(".//localfile")), 2)
        rules = ET.parse(ROOT / "config" / "local_rules.xml")
        self.assertEqual(len(rules.findall(".//rule")), 3)
        ids = [x.get("id") for x in rules.findall(".//rule")]
        self.assertEqual(len(ids), len(set(ids)))

    def test_dashboard_definition(self):
        data = json.loads((ROOT / "dashboards" / "overview.json").read_text())
        self.assertEqual(data["index_pattern"], "wazuh-alerts-*")
        self.assertGreaterEqual(len(data["panels"]), 4)


if __name__ == "__main__":
    unittest.main()
