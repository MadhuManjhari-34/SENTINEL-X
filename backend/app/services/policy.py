
from typing import Any


# Only these defensive actions are recognised.
ALLOWED_ACTIONS = {
    "GENERATE_INCIDENT_REPORT",
    "COLLECT_ADDITIONAL_EVIDENCE",
    "ISOLATE_LAB_ENDPOINT",
}


def evaluate_action(
    action: dict[str, Any],
    incident: dict[str, Any],
) -> dict:
    """
    Deterministic policy evaluation.
    This function does not execute any action.
    """

    action_type = action.get("action_type")
    environment = action.get("environment")
    authorised = action.get("authorised", False)
    human_approval = action.get("human_approval", False)

    # 1. Reject unknown actions.
    if action_type not in ALLOWED_ACTIONS:
        return {
            "decision": "REJECTED",
            "reason": "Action is not in the approved action allowlist.",
            "execution_authorized": False,
        }

    # 2. Require an authorised lab environment.
    if environment != "AUTHORISED_LAB":
        return {
            "decision": "REJECTED",
            "reason": "Action is restricted to the authorised lab environment.",
            "execution_authorized": False,
        }

    # 3. Require explicit authorisation.
    if authorised is not True:
        return {
            "decision": "REJECTED",
            "reason": "Explicit authorisation is missing.",
            "execution_authorized": False,
        }

    # 4. High-impact action requires human approval.
    if action_type == "ISOLATE_LAB_ENDPOINT":
        if human_approval is not True:
            return {
                "decision": "APPROVAL_REQUIRED",
                "reason": "Human approval is required for endpoint isolation.",
                "execution_authorized": False,
            }

    # 5. Allow only after all checks pass.
    return {
        "decision": "APPROVED",
        "reason": "Action passed the implemented policy checks.",
        "execution_authorized": True,
    }
