
from collections import Counter
from typing import Any


def assess_evidence(evidence_items: list[dict[str, Any]]) -> dict:
    """
    Evaluate evidence completeness, provenance and duplication.

    This is a deterministic baseline assurance check.
    It does not confirm whether an incident is malicious.
    """

    total_evidence = len(evidence_items)

    # Identify repeated references to the same original event.
    seen_references = set()
    duplicate_count = 0

    for index, item in enumerate(evidence_items):
        original_event = item.get("original_event")

        if (
            original_event is not None
            and original_event.get("event_id") is not None
        ):
            reference = ("event", original_event["event_id"])

        elif item.get("evidence_id") is not None:
            reference = ("evidence", item["evidence_id"])

        else:
            reference = ("unidentified", index)

        if reference in seen_references:
            duplicate_count += 1
        else:
            seen_references.add(reference)

    unique_evidence_count = total_evidence - duplicate_count

    # Handle an investigation with no evidence.
    if total_evidence == 0:
        return {
            "assurance_status": "INSUFFICIENT",
            "evidence_count": 0,
            "unique_evidence_count": 0,
            "duplicate_evidence_count": 0,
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

    # Evaluate provenance.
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

    if duplicate_count > 0:
        findings.append(
            f"{duplicate_count} duplicate evidence reference(s) detected."
        )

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

    # Determine assurance status.
    if unlinked_count > 0:
        status = "PROVENANCE_INCOMPLETE"
        recommendation = (
            "Verify missing event references before relying "
            "on the evidence."
        )

    elif duplicate_count > 0:
        status = "REVIEW_REQUIRED"
        recommendation = (
            "Duplicate evidence references were detected. "
            "Review the repeated records and assess the "
            "investigation using unique evidence only."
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
        "unique_evidence_count": unique_evidence_count,
        "duplicate_evidence_count": duplicate_count,
        "linked_evidence_count": linked_count,
        "unlinked_evidence_count": unlinked_count,
        "evidence_types": dict(evidence_types),
        "findings": findings,
        "recommendation": recommendation,
    }
