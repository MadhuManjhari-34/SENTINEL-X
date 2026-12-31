
from typing import Any

from backend.app.services.assurance import assess_evidence
from backend.app.services.challenger import challenge_investigation
from backend.app.services.policy import evaluate_action


def orchestrate_investigation(
    incident: dict[str, Any],
    evidence_items: list[dict[str, Any]],
) -> dict:
    """
    Coordinate assurance, challenge and policy evaluation.

    This orchestrator is read-only.
    It cannot execute response actions.
    """

    # 1. Evaluate evidence sufficiency.
    assurance_result = assess_evidence(evidence_items)

    # 2. Independently challenge investigation findings.
    challenge_result = challenge_investigation(
        incident,
        evidence_items,
    )

    # 3. Combine investigation assessments.
    if (
        assurance_result["assurance_status"] == "INSUFFICIENT"
        or assurance_result["assurance_status"] == "PROVENANCE_INCOMPLETE"
    ):
        overall_status = "INSUFFICIENT_EVIDENCE"

    elif (
        assurance_result["assurance_status"] == "REVIEW_REQUIRED"
        or challenge_result["assessment"] == "REQUIRES_REVIEW"
     ):
        overall_status = "REQUIRES_HUMAN_REVIEW"

    elif assurance_result["assurance_status"] == "EVIDENCE_LIMITED":
        overall_status = "EVIDENCE_LIMITED"

    else:
        overall_status = "ASSESSMENT_AVAILABLE"

    # 4. Propose a safe, non-destructive action.
    proposed_action = {
        "action_type": "GENERATE_INCIDENT_REPORT",
        "environment": "AUTHORISED_LAB",
        "authorised": True,
        "human_approval": False,
    }

    # 5. Evaluate the proposed action using deterministic policy.
    policy_result = evaluate_action(
        proposed_action,
        incident,
    )

    # 6. Prevent action authorisation when investigation is uncertain.
    if overall_status != "ASSESSMENT_AVAILABLE":
        policy_result = {
            "decision": "APPROVAL_REQUIRED",
            "reason": (
                "Investigation requires further review before "
                "a response action can be authorised."
            ),
            "execution_authorized": False,
        }

    # 7. Build consolidated investigation report.
    return {
        "incident_id": incident.get("incident_id"),
        "overall_status": overall_status,

        "investigation_components": {
            "assurance": assurance_result,
            "challenge": challenge_result,
        },

        "policy_evaluation": {
            "proposed_action": proposed_action,
            "result": policy_result,
        },

        "decision_summary": {
            "evidence_count": len(evidence_items),
            "human_review_required": (
                overall_status != "ASSESSMENT_AVAILABLE"
            ),
            "execution_mode": "READ_ONLY",
            "response_action_authorized": False,
        },
    }
