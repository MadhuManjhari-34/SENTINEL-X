
import unittest

from backend.app.services.policy import evaluate_action


class TestPolicyEngine(unittest.TestCase):

    def setUp(self):
        self.incident = {
            "incident_id": 3,
            "severity": "HIGH",
            "status": "OPEN",
        }

    def test_approved_report_generation(self):
        action = {
            "action_type": "GENERATE_INCIDENT_REPORT",
            "environment": "AUTHORISED_LAB",
            "authorised": True,
            "human_approval": False,
        }

        result = evaluate_action(action, self.incident)

        self.assertEqual(result["decision"], "APPROVED")
        self.assertTrue(result["execution_authorized"])

    def test_unknown_action_rejected(self):
        action = {
            "action_type": "UNKNOWN_ACTION",
            "environment": "AUTHORISED_LAB",
            "authorised": True,
        }

        result = evaluate_action(action, self.incident)

        self.assertEqual(result["decision"], "REJECTED")
        self.assertFalse(result["execution_authorized"])

    def test_unauthorised_environment_rejected(self):
        action = {
            "action_type": "GENERATE_INCIDENT_REPORT",
            "environment": "PUBLIC_NETWORK",
            "authorised": True,
        }

        result = evaluate_action(action, self.incident)

        self.assertEqual(result["decision"], "REJECTED")

    def test_missing_authorisation_rejected(self):
        action = {
            "action_type": "GENERATE_INCIDENT_REPORT",
            "environment": "AUTHORISED_LAB",
            "authorised": False,
        }

        result = evaluate_action(action, self.incident)

        self.assertEqual(result["decision"], "REJECTED")

    def test_endpoint_isolation_requires_approval(self):
        action = {
            "action_type": "ISOLATE_LAB_ENDPOINT",
            "environment": "AUTHORISED_LAB",
            "authorised": True,
            "human_approval": False,
        }

        result = evaluate_action(action, self.incident)

        self.assertEqual(result["decision"], "APPROVAL_REQUIRED")
        self.assertFalse(result["execution_authorized"])

    def test_endpoint_isolation_with_approval(self):
        action = {
            "action_type": "ISOLATE_LAB_ENDPOINT",
            "environment": "AUTHORISED_LAB",
            "authorised": True,
            "human_approval": True,
        }

        result = evaluate_action(action, self.incident)

        self.assertEqual(result["decision"], "APPROVED")
        self.assertTrue(result["execution_authorized"])


if __name__ == "__main__":
    unittest.main()
