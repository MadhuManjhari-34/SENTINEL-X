
from collections import Counter
from typing import Any


def assess_evidence(evidence_items: list[dict[str, Any]]) -> dict:
    """
    Evaluate evidence completeness, provenance and duplication.

    Supports both original network events and stored telemetry.
    This deterministic check does not confirm malicious activity.
    """

    total_evidence = len(evidence_items)

    seen_references = set()
    duplicate_count = 0

    for index, item in enumerate(evidence_items):
        original_event = item.get("original_event")
        telemetry_event = item.get("telemetry_event")

        if (
            original_event is not None
            and original_event.get("event_id") is not None
        ):
            reference = ("event", original_event["event_id"])

        elif (
            telemetry_event is not None
            and telemetry_event.get("telemetry_event_id") is not None
        ):
            reference = (
                "telemetry",
                telemetry_event["telemetry_event_id"],
            )

        elif item.get("evidence_id") is not None:
            reference = ("evidence", item["evidence_id"])

        else:
            reference = ("unidentified", index)

        if reference in seen_references:
            duplicate_count += 1
        else:
            seen_references.add(reference)

    unique_evidence_count = total_evidence - duplicate_count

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

    def has_valid_provenance(item: dict[str, Any]) -> bool:
        original_event = item.get("original_event")
        telemetry_event = item.get("telemetry_event")

        has_original_event = (
            original_event is not None
            and original_event.get("event_id") is not None
        )

        has_telemetry_event = (
            telemetry_event is not None
            and telemetry_event.get("telemetry_event_id") is not None
        )

        return has_original_event or has_telemetry_event

    linked_count = sum(
        1 for item in evidence_items
        if has_valid_provenance(item)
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
            "valid linked original event or telemetry record."
        )

    if len(evidence_types) == 1:
        findings.append(
            "Evidence contains only one evidence type. "
            "Independent corroboration is not established."
        )

    if linked_count == total_evidence:
        findings.append(
            "All evidence records have valid linked provenance."
        )

    if unlinked_count > 0:
        status = "PROVENANCE_INCOMPLETE"
        recommendation = (
            "Verify missing event or telemetry references before "
            "relying on the evidence."
        )

    elif duplicate_count > 0:
        status = "REVIEW_REQUIRED"
        recommendation = (
            "Duplicate evidence references were detected. "
            "Review repeated records and assess unique evidence."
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
