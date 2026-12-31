
from collections import Counter
from typing import Any


def assess_evidence(evidence_items: list[dict[str, Any]]) -> dict:
    """
    Evaluate evidence completeness and provenance.

    This is a deterministic baseline assurance check.
    It does not confirm whether an incident is malicious.
    """

    total_evidence = len(evidence_items)

    if total_evidence == 0:
        return {
            "assurance_status": "INSUFFICIENT",
            "evidence_count": 0,
            "linked_evidence_count": 0,
            "unlinked_evidence_count": 0,
            "evidence_types": {},
            "findings": [
                "No supporting evidence is available."
            ],
            "recommendation": (
                "Collect supporting telemetry before reaching "
                "an investigation conclusion."
            ),
        }

    linked_count = sum(
        1
        for item in evidence_items
        if item.get("original_event") is not None
    )

    unlinked_count = total_evidence - linked_count

    evidence_types = Counter(
        item.get("evidence_type", "UNKNOWN")
        for item in evidence_items
    )

    findings = []

    if unlinked_count > 0:
        findings.append(
            f"{unlinked_count} evidence record(s) have no "
            "linked original network event."
        )

    if len(evidence_types) == 1:
        findings.append(
            "Evidence contains only one evidence type. "
            "Independent corroboration is not established."
        )

    if linked_count == total_evidence:
        findings.append(
            "All evidence records have linked original events."
        )

    if unlinked_count > 0:
        status = "PROVENANCE_INCOMPLETE"
        recommendation = (
            "Verify missing event references before relying "
            "on the evidence."
        )

    elif len(evidence_types) == 1:
        status = "EVIDENCE_LIMITED"
        recommendation = (
            "Collect independent telemetry, such as endpoint "
            "or additional network evidence, before reaching "
            "a high-confidence conclusion."
        )

    else:
        status = "REVIEW_REQUIRED"
        recommendation = (
            "Review evidence consistency and investigate "
            "alternative explanations."
        )

    return {
        "assurance_status": status,
        "evidence_count": total_evidence,
        "linked_evidence_count": linked_count,
        "unlinked_evidence_count": unlinked_count,
        "evidence_types": dict(evidence_types),
        "findings": findings,
        "recommendation": recommendation,
    }
