
from collections import Counter
from typing import Any


def _get_source_domain(item: dict[str, Any]) -> str:
    """Classify evidence into a telemetry domain."""

    telemetry_event = item.get("telemetry_event") or {}

    source_type = str(
        telemetry_event.get("source_type", "")
    ).upper()

    evidence_type = str(
        item.get("evidence_type", "")
    ).upper()

    source = str(item.get("source", "")).upper()

    if source_type in {
        "NETWORK",
        "ENDPOINT",
        "THREAT_INTEL",
        "THREAT_INTELLIGENCE",
    }:
        return (
            "THREAT_INTELLIGENCE"
            if source_type in {"THREAT_INTEL", "THREAT_INTELLIGENCE"}
            else source_type
        )

    if "THREAT" in evidence_type:
        return "THREAT_INTELLIGENCE"

    if "ENDPOINT" in evidence_type:
        return "ENDPOINT"

    if "NETWORK" in evidence_type:
        return "NETWORK"

    if "THREAT" in source or "INTEL" in source:
        return "THREAT_INTELLIGENCE"

    if "ENDPOINT" in source or "SYSMON" in source or "WINDOWS" in source:
        return "ENDPOINT"

    if "NETWORK" in source or "ZEEK" in source or "SURICATA" in source:
        return "NETWORK"

    return "UNKNOWN"


def assess_evidence(evidence_items: list[dict[str, Any]]) -> dict:
    """
    Evaluate evidence completeness, provenance, duplication,
    source diversity and cross-domain evidence presence.

    This deterministic assessment does not confirm malicious activity.
    """

    total_evidence = len(evidence_items)

    if total_evidence == 0:
        return {
            "assurance_status": "INSUFFICIENT",
            "evidence_count": 0,
            "unique_evidence_count": 0,
            "unique_event_count": 0,
            "duplicate_evidence_count": 0,
            "duplicate_event_reference_count": 0,
            "linked_evidence_count": 0,
            "unlinked_evidence_count": 0,
            "evidence_types": {},
            "source_count": 0,
            "source_domains": [],
            "independent_source_domains": 0,
            "corroboration_status": "NOT_ESTABLISHED",
            "findings": [
                "No supporting evidence is available."
            ],
            "recommendation": (
                "Collect supporting telemetry before reaching "
                "an investigation conclusion."
            ),
        }

    seen_evidence_ids = set()
    seen_event_references = set()

    duplicate_evidence_count = 0
    duplicate_event_reference_count = 0

    for index, item in enumerate(evidence_items):

        evidence_id = item.get("evidence_id")

        if evidence_id is not None:
            if evidence_id in seen_evidence_ids:
                duplicate_evidence_count += 1
            else:
                seen_evidence_ids.add(evidence_id)

        event_references = []

        original_event = item.get("original_event") or {}
        telemetry_event = item.get("telemetry_event") or {}

        if original_event.get("event_id") is not None:
            event_references.append(
                ("network", original_event["event_id"])
            )

        if telemetry_event.get("telemetry_event_id") is not None:
            event_references.append(
                ("telemetry", telemetry_event["telemetry_event_id"])
            )

        for reference in event_references:
            if reference in seen_event_references:
                duplicate_event_reference_count += 1
            else:
                seen_event_references.add(reference)

    unique_evidence_count = (
        len(seen_evidence_ids)
        + sum(
            1 for item in evidence_items
            if item.get("evidence_id") is None
        )
    )

    unique_event_count = len(seen_event_references)

    def has_valid_provenance(item: dict[str, Any]) -> bool:
        original_event = item.get("original_event")
        telemetry_event = item.get("telemetry_event")

        network_reference = item.get("event_reference_id")
        telemetry_reference = item.get("telemetry_reference_id")

        network_valid = (
            original_event is not None
            and original_event.get("event_id") is not None
            and (
                network_reference is None
                or original_event.get("event_id") == network_reference
            )
        )

        telemetry_valid = (
            telemetry_event is not None
            and telemetry_event.get("telemetry_event_id") is not None
            and (
                telemetry_reference is None
                or telemetry_event.get("telemetry_event_id")
                == telemetry_reference
            )
        )

        return network_valid or telemetry_valid

    invalid_reference_count = sum(
        1
        for item in evidence_items
        if (
            (
                item.get("event_reference_id") is not None
                and not (
                    item.get("original_event") is not None
                    and item["original_event"].get("event_id")
                    == item["event_reference_id"]
                )
            )
            or (
                item.get("telemetry_reference_id") is not None
                and not (
                    item.get("telemetry_event") is not None
                    and item["telemetry_event"].get("telemetry_event_id")
                    == item["telemetry_reference_id"]
                )
            )
        )
    )

    linked_count = sum(
        1 for item in evidence_items
        if has_valid_provenance(item)
    )

    unlinked_count = sum(
        1 for item in evidence_items
        if (
            item.get("event_reference_id") is None
            and item.get("telemetry_reference_id") is None
            and not has_valid_provenance(item)
        )
    )

    evidence_types = Counter(
        item.get("evidence_type", "UNKNOWN")
        for item in evidence_items
    )

    source_labels = {
        str(item["source"]).strip().upper()
        for item in evidence_items
        if item.get("source")
    }

    source_domains = sorted({
        _get_source_domain(item)
        for item in evidence_items
    })

    known_domains = [
        domain for domain in source_domains
        if domain != "UNKNOWN"
    ]

    independent_source_domains = len(set(known_domains))

    corroboration_status = (
        "CROSS_DOMAIN_EVIDENCE_PRESENT"
        if independent_source_domains > 1
        else "NOT_ESTABLISHED"
    )

    findings = []

    if invalid_reference_count > 0:
        findings.append(
            f"{invalid_reference_count} invalid source reference(s) detected."
        )

    if duplicate_evidence_count > 0:
        findings.append(
            f"{duplicate_evidence_count} duplicate evidence record(s) detected."
        )

    if duplicate_event_reference_count > 0:
        findings.append(
            f"{duplicate_event_reference_count} repeated source event reference(s) detected."
        )

    if unlinked_count > 0:
        findings.append(
            f"{unlinked_count} evidence record(s) have no valid linked original event or telemetry record."
        )

    if independent_source_domains <= 1:
        findings.append(
            "Independent cross-domain corroboration is not established."
        )
    else:
        findings.append(
            "Evidence is present across multiple telemetry domains. "
            "This does not by itself establish incident corroboration."
        )

    if linked_count == total_evidence:
        findings.append(
            "All evidence records have valid linked provenance."
        )

    if invalid_reference_count > 0:
        status = "PROVENANCE_INVALID"
        recommendation = (
            "Verify unresolved source references before relying on this evidence."
        )

    elif unlinked_count > 0:
        status = "PROVENANCE_INCOMPLETE"
        recommendation = (
            "Verify missing event or telemetry references before relying on the evidence."
        )

    elif duplicate_evidence_count > 0 or duplicate_event_reference_count > 0:
        status = "REVIEW_REQUIRED"
        recommendation = (
            "Review repeated evidence records and source event references."
        )

    elif independent_source_domains <= 1:
        status = "EVIDENCE_LIMITED"
        recommendation = (
            "Collect evidence from additional independent telemetry domains."
        )

    else:
        status = "REVIEW_REQUIRED"
        recommendation = (
            "Review evidence consistency, source dependencies and alternative explanations."
        )

    return {
        "assurance_status": status,
        "evidence_count": total_evidence,
        "unique_evidence_count": unique_evidence_count,
        "unique_event_count": unique_event_count,
        "duplicate_evidence_count": duplicate_evidence_count,
        "duplicate_event_reference_count": duplicate_event_reference_count,
        "linked_evidence_count": linked_count,
        "unlinked_evidence_count": unlinked_count,
        "evidence_types": dict(evidence_types),
        "source_count": len(source_labels),
        "source_domains": source_domains,
        "independent_source_domains": independent_source_domains,
        "corroboration_status": corroboration_status,
        "findings": findings,
        "recommendation": recommendation,
        "invalid_reference_count": invalid_reference_count,
    }
