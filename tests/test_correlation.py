import unittest

from backend.app.services.correlation import correlate_alerts


class TestCorrelation(unittest.TestCase):

    def test_related_alerts_are_grouped(self):
        alerts = [
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "HIGH",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "destination_port": 443,
            },
            {
                "type": "PORT_SCAN_INDICATOR",
                "severity": "MEDIUM",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "ports_contacted": [21, 22, 80],
            },
        ]

        result = correlate_alerts(alerts)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["alert_count"], 2)
        self.assertEqual(result[0]["severity"], "HIGH")
        self.assertEqual(
            len(result[0]["incident_types"]), 2
        )
        self.assertEqual(
            result[0]["destination_ports"],
            [21, 22, 80, 443],
        )

    def test_unrelated_sources_remain_separate(self):
        alerts = [
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "HIGH",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "destination_port": 443,
            },
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "HIGH",
                "source_ip": "10.0.0.8",
                "destination_ip": "192.0.2.10",
                "destination_port": 443,
            },
        ]

        result = correlate_alerts(alerts)

        self.assertEqual(len(result), 2)


    def test_duplicate_alerts_are_preserved_for_review(self):
        alert = {
            "type": "SYN_FLOOD_INDICATOR",
            "severity": "HIGH",
            "source_ip": "10.0.0.5",
            "destination_ip": "192.0.2.10",
            "destination_port": 443,
        }

        result = correlate_alerts([alert, alert.copy()])

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["alert_count"], 2)

    def test_different_destinations_remain_separate(self):
        alerts = [
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "HIGH",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "destination_port": 443,
            },
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "MEDIUM",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.20",
                "destination_port": 80,
            },
        ]

        result = correlate_alerts(alerts)

        self.assertEqual(len(result), 2)

    def test_critical_severity_takes_priority(self):
        alerts = [
            {
                "type": "PORT_SCAN_INDICATOR",
                "severity": "MEDIUM",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "ports_contacted": [22, 80],
            },
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "CRITICAL",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "destination_port": 443,
            },
        ]

        result = correlate_alerts(alerts)

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["severity"], "CRITICAL")


    def test_alerts_outside_time_window_remain_separate(self):
        alerts = [
            {
                "type": "SYN_FLOOD_INDICATOR",
                "severity": "HIGH",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "destination_port": 443,
                "event_timestamps": [
                    "2026-12-30T10:00:00",
                    "2026-12-30T10:00:05",
                ],
            },
            {
                "type": "PORT_SCAN_INDICATOR",
                "severity": "MEDIUM",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "ports_contacted": [21, 22, 80],
                "event_timestamps": [
                    "2026-12-30T10:02:00",
                    "2026-12-30T10:02:05",
                ],
            },
        ]

        result = correlate_alerts(
            alerts,
            correlation_window=60,
        )

        self.assertEqual(len(result), 2)

    def test_chained_overlapping_alerts_are_grouped(self):
        alerts = [
            {
                "type": "ALERT_A",
                "severity": "LOW",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "event_timestamps": [
                    "2026-12-31T10:00:00+00:00",
                    "2026-12-31T10:00:50+00:00",
                ],
            },
            {
                "type": "ALERT_B",
                "severity": "MEDIUM",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "event_timestamps": [
                    "2026-12-31T10:00:50+00:00",
                    "2026-12-31T10:01:40+00:00",
                ],
            },
            {
                "type": "ALERT_C",
                "severity": "HIGH",
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
                "event_timestamps": [
                    "2026-12-31T10:01:40+00:00",
                    "2026-12-31T10:02:30+00:00",
                ],
            },
        ]

        incidents = correlate_alerts(alerts)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_count"], 3)
        self.assertEqual(incidents[0]["severity"], "HIGH")


    
    def test_different_protocols_remain_separate(self):
        base = {
            "type": "NETWORK_ACTIVITY",
            "severity": "MEDIUM",
            "source_ip": "10.0.0.5",
            "destination_ip": "192.0.2.10",
        }

        alerts = [
            {**base, "protocol": "TCP"},
            {**base, "protocol": "UDP"},
        ]

        result = correlate_alerts(alerts)

        self.assertEqual(len(result), 2)

    def test_same_protocol_alerts_are_grouped(self):
        base = {
            "type": "NETWORK_ACTIVITY",
            "severity": "MEDIUM",
            "source_ip": "10.0.0.5",
            "destination_ip": "192.0.2.10",
            "protocol": "TCP",
        }

        result = correlate_alerts([
            base,
            {**base, "type": "PORT_SCAN_INDICATOR"},
        ])

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["protocol"], "TCP")

    def test_invalid_timestamp_is_rejected(self):
        alert = {
            "type": "NETWORK_ACTIVITY",
            "severity": "HIGH",
            "source_ip": "10.0.0.5",
            "destination_ip": "192.0.2.10",
            "event_timestamps": ["not-a-valid-timestamp"],
        }

        with self.assertRaises(ValueError):
            correlate_alerts([alert])

    def test_untimed_alerts_report_missing_temporal_correlation(self):
        alert = {
            "type": "NETWORK_ACTIVITY",
            "severity": "HIGH",
            "source_ip": "10.0.0.5",
            "destination_ip": "192.0.2.10",
        }

        result = correlate_alerts([alert])

        self.assertEqual(
            result[0]["correlation_method"],
            "IP_PROTOCOL_GROUPING_UNTIMED",
        )
        self.assertIn(
            "Temporal correlation has not been established.",
            result[0]["correlation_explanation"],
        )
    

if __name__ == "__main__":
    unittest.main()