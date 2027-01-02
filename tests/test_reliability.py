
import unittest

from backend.app.services.assurance import assess_evidence
from backend.app.services.challenger import challenge_investigation
from backend.app.services.orchestrator import orchestrate_investigation


class TestInvestigationReliability(unittest.TestCase):

    def setUp(self):
        self.incident = {
            "incident_id": 99,
            "incident_type": "SYN_FLOOD_INDICATOR",
            "severity": "HIGH",
            "source_ip": "10.0.0.5",
            "destination_ip": "192.0.2.10",
            "destination_port": 443,
        }

    def test_missing_evidence_assurance(self):
        result = assess_evidence([])

        self.assertEqual(
            result["assurance_status"],
            "INSUFFICIENT"
        )
        self.assertEqual(result["evidence_count"], 0)

    def test_missing_evidence_challenge(self):
        result = challenge_investigation(
            self.incident,
            []
        )

        self.assertEqual(result["assessment"], "REQUIRES_REVIEW")
        self.assertEqual(result["challenges"][0]["type"], "MISSING_EVIDENCE")

    def test_missing_evidence_orchestration(self):
        result = orchestrate_investigation(
            self.incident,
            []
        )

        self.assertEqual(
            result["overall_status"],
            "INSUFFICIENT_EVIDENCE"
        )
        self.assertTrue(
            result["decision_summary"]["human_review_required"]
        )
        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )



    def test_contradictory_evidence_challenge(self):
        evidence = [
            {
                "evidence_id": 101,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 201,
                    "source_ip": "10.0.0.99",
                    "destination_ip": "192.0.2.10",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "flags": "SYN",
                },
            }
        ]

        result = challenge_investigation(
            self.incident,
            evidence,
        )

        self.assertEqual(result["assessment"], "REQUIRES_REVIEW")
        self.assertTrue(
            any(
                challenge["type"] == "ENDPOINT_MISMATCH"
                for challenge in result["challenges"]
            )
        )

    def test_contradictory_evidence_orchestration(self):
        evidence = [
            {
                "evidence_id": 101,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 201,
                    "source_ip": "10.0.0.99",
                    "destination_ip": "192.0.2.10",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "flags": "SYN",
                },
            }
        ]

        result = orchestrate_investigation(
            self.incident,
            evidence,
        )

        self.assertEqual(
            result["overall_status"],
            "REQUIRES_HUMAN_REVIEW",
        )
        self.assertTrue(
            result["decision_summary"]["human_review_required"]
        )
        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )


    def test_unlinked_evidence_assurance(self):
        evidence = [{
            "evidence_id": 102,
            "evidence_type": "NETWORK_EVENT",
            "original_event": None,
        }]

        result = assess_evidence(evidence)

        self.assertEqual(
            result["assurance_status"],
            "PROVENANCE_INCOMPLETE"
        )
        self.assertEqual(
            result["unlinked_evidence_count"],
            1
        )

    def test_unlinked_evidence_challenge_and_orchestration(self):
        evidence = [{
            "evidence_id": 102,
            "evidence_type": "NETWORK_EVENT",
            "original_event": None,
        }]

        challenge = challenge_investigation(
            self.incident,
            evidence
        )

        self.assertTrue(
            any(
                item["type"] == "INCOMPLETE_PROVENANCE"
                for item in challenge["challenges"]
            )
        )

        result = orchestrate_investigation(
            self.incident,
            evidence
        )

        self.assertEqual(
            result["overall_status"],
            "INSUFFICIENT_EVIDENCE"
        )

        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )



    def test_uncertain_investigation_blocks_endpoint_isolation(self):
        evidence = []

        result = orchestrate_investigation(
            self.incident,
            evidence
        )

        policy = result["policy_evaluation"]["result"]

        self.assertEqual(
            result["overall_status"],
            "INSUFFICIENT_EVIDENCE"
        )
        self.assertFalse(policy["execution_authorized"])
        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )

    def test_human_review_blocks_response_authorisation(self):
        evidence = [{
            "evidence_id": 103,
            "evidence_type": "NETWORK_EVENT",
            "original_event": {
                "event_id": 103,
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
            },
        }]

        result = orchestrate_investigation(
            self.incident,
            evidence
        )

        self.assertEqual(
            result["overall_status"],
            "REQUIRES_HUMAN_REVIEW"
        )
        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )

    
    def test_single_source_evidence_is_limited(self):
        evidence = [{
            "evidence_id": 104,
            "evidence_type": "NETWORK_EVENT",
            "original_event": {
                "event_id": 104,
                "source_ip": "10.0.0.5",
                "destination_ip": "192.0.2.10",
            },
        }]

        result = assess_evidence(evidence)

        self.assertEqual(
            result["assurance_status"],
            "EVIDENCE_LIMITED"
        )
        self.assertEqual(result["evidence_count"], 1)
        self.assertEqual(result["linked_evidence_count"], 1)

    
    def test_multiple_evidence_types_require_review(self):
        evidence = [
            {
                "evidence_id": 105,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 105,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                },
            },
            {
                "evidence_id": 106,
                "evidence_type": "ENDPOINT_EVENT",
                "original_event": {
                    "event_id": 106,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                },
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(
            result["assurance_status"],
            "REVIEW_REQUIRED"
        )
        self.assertEqual(result["evidence_count"], 2)
        self.assertEqual(result["linked_evidence_count"], 2)
        self.assertEqual(len(result["evidence_types"]), 2)


    def test_conflicting_event_details_are_detected(self):
        evidence = [
            {
                "evidence_id": 107,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 500,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "flags": "SYN",
                },
            },
            {
                "evidence_id": 108,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 500,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                    "destination_port": 80,
                    "protocol": "TCP",
                    "flags": "SYN",
                },
            },
        ]

        result = challenge_investigation(
            self.incident,
            evidence
        )

        self.assertTrue(
            any(
                item["type"] == "CONFLICTING_EVENT_DETAILS"
                for item in result["challenges"]
            )
        )

        self.assertEqual(
            result["assessment"],
            "REQUIRES_REVIEW"
        )


    def test_conflicting_evidence_requires_human_review(self):
        evidence = [
            {
                "evidence_id": 109,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 501,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                    "destination_port": 443,
                    "protocol": "TCP",
                    "flags": "SYN",
                },
            },
            {
                "evidence_id": 110,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 501,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                    "destination_port": 80,
                    "protocol": "TCP",
                    "flags": "SYN",
                },
            },
        ]

        result = orchestrate_investigation(
            self.incident,
            evidence
        )

        self.assertEqual(
            result["overall_status"],
            "REQUIRES_HUMAN_REVIEW"
        )

        self.assertTrue(
            result["decision_summary"]["human_review_required"]
        )

        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )


    
    def test_duplicate_evidence_references_are_detected(self):
        evidence = [
            {
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 101,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                },
            },
            {
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 101,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                },
            },
            {
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 102,
                    "source_ip": "10.0.0.5",
                    "destination_ip": "192.0.2.10",
                },
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(result["evidence_count"], 3)
        self.assertEqual(result["unique_evidence_count"], 3)
        self.assertEqual(result["unique_event_count"], 2)
        self.assertEqual(result["duplicate_evidence_count"], 0)
        self.assertEqual(result["duplicate_event_reference_count"], 1)
        self.assertEqual(result["assurance_status"], "REVIEW_REQUIRED")

    
    def test_duplicate_evidence_requires_human_review(self):
        evidence = [
            {
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 201,
                    "source_ip": self.incident["source_ip"],
                    "destination_ip": self.incident["destination_ip"],
                },
            },
            {
                "evidence_type": "NETWORK_EVENT",
                "original_event": {
                    "event_id": 201,
                    "source_ip": self.incident["source_ip"],
                    "destination_ip": self.incident["destination_ip"],
                },
            },
        ]

        result = orchestrate_investigation(
            self.incident,
            evidence,
        )

        self.assertEqual(
            result["overall_status"],
            "REQUIRES_HUMAN_REVIEW",
        )

        self.assertTrue(
            result["decision_summary"]["human_review_required"]
        )

        self.assertFalse(
            result["decision_summary"]["response_action_authorized"]
        )


    
    def test_network_and_endpoint_domains_detected(self):
        evidence = [
            {
                "evidence_id": 201,
                "evidence_type": "NETWORK_EVENT",
                "source": "ZEEK",
                "original_event": {"event_id": 301},
            },
            {
                "evidence_id": 202,
                "evidence_type": "ENDPOINT_EVENT",
                "source": "WINDOWS",
                "telemetry_event": {
                    "telemetry_event_id": 302,
                    "source_type": "ENDPOINT",
                },
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(
            result["source_domains"],
            ["ENDPOINT", "NETWORK"],
        )
        self.assertEqual(result["independent_source_domains"], 2)
        self.assertEqual(
            result["corroboration_status"],
            "CROSS_DOMAIN_EVIDENCE_PRESENT",
        )

    def test_network_only_evidence_is_not_cross_domain(self):
        evidence = [
            {
                "evidence_id": 203,
                "evidence_type": "NETWORK_EVENT",
                "source": "SENTINEL_X_NETWORK_INGESTION",
                "original_event": {"event_id": 303},
            },
            {
                "evidence_id": 204,
                "evidence_type": "NETWORK_TELEMETRY",
                "source": "ZEEK",
                "telemetry_event": {
                    "telemetry_event_id": 304,
                    "source_type": "NETWORK",
                },
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(result["independent_source_domains"], 1)
        self.assertEqual(
            result["corroboration_status"],
            "NOT_ESTABLISHED",
        )

    def test_threat_intelligence_domain_detected(self):
        evidence = [
            {
                "evidence_id": 205,
                "evidence_type": "THREAT_INTELLIGENCE",
                "source": "SENTINEL_TEST_FEED",
                "telemetry_event": {
                    "telemetry_event_id": 305,
                    "source_type": "THREAT_INTEL",
                },
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(
            result["source_domains"],
            ["THREAT_INTELLIGENCE"],
        )
        self.assertEqual(result["independent_source_domains"], 1)

    def test_unknown_source_is_not_independent_domain(self):
        evidence = [
            {
                "evidence_id": 206,
                "evidence_type": "UNKNOWN_EVENT",
                "source": "UNRECOGNISED_SOURCE",
                "original_event": {"event_id": 306},
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(result["source_domains"], ["UNKNOWN"])
        self.assertEqual(result["independent_source_domains"], 0)
        self.assertEqual(
            result["corroboration_status"],
            "NOT_ESTABLISHED",
        )


    
    def test_unique_evidence_and_unique_events_are_counted_separately(self):
        evidence = [
            {
                "evidence_id": 101,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {"event_id": 501},
            },
            {
                "evidence_id": 102,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {"event_id": 501},
            },
            {
                "evidence_id": 103,
                "evidence_type": "NETWORK_EVENT",
                "original_event": {"event_id": 502},
            },
        ]

        result = assess_evidence(evidence)

        self.assertEqual(result["evidence_count"], 3)
        self.assertEqual(result["unique_evidence_count"], 3)
        self.assertEqual(result["unique_event_count"], 2)
        self.assertEqual(result["duplicate_evidence_count"], 0)
        self.assertEqual(result["duplicate_event_reference_count"], 1)
        self.assertEqual(result["assurance_status"], "REVIEW_REQUIRED")


    
    def test_missing_source_event_is_detected_as_invalid_provenance(self):
        evidence = [
            {
                "evidence_id": 301,
                "evidence_type": "NETWORK_EVENT",
                "event_reference_id": 999,
                "original_event": None,
                "telemetry_event": None,
            }
        ]

        result = assess_evidence(evidence)

        self.assertEqual(
            result["invalid_reference_count"],
            1
        )

        self.assertEqual(
            result["assurance_status"],
            "PROVENANCE_INVALID"
        )


    
    def test_syn_flood_alternative_explanation(self):
        result = challenge_investigation(self.incident, [])

        alternatives = result["alternative_explanations"]

        self.assertTrue(
            any(
                item["hypothesis"] == "LEGITIMATE_TRAFFIC_SPIKE"
                for item in alternatives
            )
        )

    def test_port_scan_alternative_explanation(self):
        incident = {
            **self.incident,
            "incident_type": "PORT_SCAN_INDICATOR",
        }

        result = challenge_investigation(incident, [])

        alternatives = result["alternative_explanations"]

        self.assertTrue(
            any(
                item["hypothesis"] == "AUTHORISED_SECURITY_SCANNING"
                for item in alternatives
            )
        )

    def test_unknown_incident_has_no_unsupported_hypothesis(self):
        incident = {
            **self.incident,
            "incident_type": "UNKNOWN_INDICATOR",
        }

        result = challenge_investigation(incident, [])

        self.assertEqual(
            result["alternative_explanations"],
            []
        )

    def test_alternative_explanations_are_not_confirmed_facts(self):
        result = challenge_investigation(self.incident, [])

        for item in result["alternative_explanations"]:
            self.assertIn("verification_needed", item)
            self.assertNotIn("confirmed", item)
            self.assertNotIn("is_true", item)



if __name__ == "__main__":
    unittest.main()
