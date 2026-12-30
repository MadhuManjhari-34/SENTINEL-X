
import unittest

from src.detector import detect_syn_flood, detect_port_scan


def create_event(source, destination, port, second):
    return {
        "timestamp": f"2026-12-30T10:00:{second:02d}",
        "source_ip": source,
        "destination_ip": destination,
        "destination_port": port,
        "protocol": "TCP",
        "flags": "SYN"
    }


class TestSentinelDetection(unittest.TestCase):

    def test_detect_syn_flood(self):
        events = [
            create_event("10.0.0.5", "192.0.2.10", 443, second)
            for second in range(5)
        ]

        alerts = detect_syn_flood(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "SYN_FLOOD_INDICATOR")

    def test_detect_port_scan(self):
        ports = [21, 22, 23, 80, 443]

        events = [
            create_event("10.0.0.8", "192.0.2.20", port, second * 2)
            for second, port in enumerate(ports)
        ]

        alerts = detect_port_scan(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "PORT_SCAN_INDICATOR")
        self.assertEqual(alerts[0]["unique_port_count"], 5)

    def test_normal_traffic_no_syn_flood(self):
        events = [
            create_event("10.0.0.9", "192.0.2.30", 443, second)
            for second in range(3)
        ]

        alerts = detect_syn_flood(events)

        self.assertEqual(len(alerts), 0)

    def test_normal_traffic_no_port_scan(self):
        events = [
            create_event("10.0.0.9", "192.0.2.30", 443, second)
            for second in range(3)
        ]

        alerts = detect_port_scan(events)

        self.assertEqual(len(alerts), 0)

    def test_empty_events(self):
        self.assertEqual(detect_syn_flood([]), [])
        self.assertEqual(detect_port_scan([]), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
