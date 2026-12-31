
from typing import Any


def challenge_investigation(
    incident: dict[str, Any],
    evidence_items: list[dict[str, Any]],
) -> dict:
    """
    Independently challenge an incident using available evidence.

    Read-only component. Does not modify incidents or execute actions.
    """

    challenges = []
    unresolved_questions = []

    if not evidence_items:
        challenges.append({
            "type": "MISSING_EVIDENCE",
            "severity": "HIGH",
            "observation": "No supporting evidence was provided.",
        })

        unresolved_questions.append(
            "What telemetry supports the initial detection?"
        )

    evidence_types = {
        item.get("evidence_type", "UNKNOWN")
        for item in evidence_items
    }

    if len(evidence_types) <= 1 and evidence_items:
        challenges.append({
            "type": "SINGLE_SOURCE_DEPENDENCY",
            "severity": "MEDIUM",
            "observation": (
                "The investigation relies on only one evidence type. "
                "Independent corroboration is unavailable."
            ),
        })

        unresolved_questions.append(
            "Can endpoint or another independent telemetry source "
            "corroborate this network activity?"
        )

    linked_events = [
        item["original_event"]
        for item in evidence_items
        if item.get("original_event") is not None
    ]

    if len(linked_events) != len(evidence_items):
        challenges.append({
            "type": "INCOMPLETE_PROVENANCE",
            "severity": "HIGH",
            "observation": (
                "Some evidence records do not have linked original events."
            ),
        })

        unresolved_questions.append(
            "Can the missing original event references be recovered?"
        )

    # Check whether evidence relates to the incident's network endpoints.


    # Detect conflicting details for the same original event reference.
    event_references = {}

    for event in linked_events:
        event_id = event.get("event_id")

        if event_id is None:
            continue

        event_details = {
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get("destination_ip"),
            "destination_port": event.get("destination_port"),
            "protocol": event.get("protocol"),
            "flags": event.get("flags"),
        }

        if event_id in event_references:
            if event_references[event_id] != event_details:
                challenges.append({
                    "type": "CONFLICTING_EVENT_DETAILS",
                    "severity": "HIGH",
                    "observation": (
                        f"Conflicting details were found for "
                        f"original event {event_id}."
                    ),
                })

                unresolved_questions.append(
                    f"Which record contains the correct details "
                    f"for original event {event_id}?"
                )
        else:
            event_references[event_id] = event_details



    for event in linked_events:
        if (
            event.get("source_ip") != incident.get("source_ip")
            or event.get("destination_ip") != incident.get("destination_ip")
        ):
            challenges.append({
                "type": "ENDPOINT_MISMATCH",
                "severity": "HIGH",
                "observation": (
                    f"Event {event.get('event_id')} does not match "
                    "the incident's source and destination IP addresses."
                ),
            })

            unresolved_questions.append(
                "Why does this evidence reference different endpoints?"
            )

    if not challenges:
        challenges.append({
            "type": "NO_OBVIOUS_CONTRADICTION",
            "severity": "INFO",
            "observation": (
                "No obvious contradiction was identified by the "
                "implemented checks. This does not prove the incident."
            ),
        })

    return {
        "challenge_count": len(challenges),
        "challenges": challenges,
        "unresolved_questions": unresolved_questions,
         "assessment": (
            "REQUIRES_REVIEW"
            if any(
                challenge["type"] != "NO_OBVIOUS_CONTRADICTION"
                for challenge in challenges
            )
            else "NO_OBVIOUS_CONTRADICTION_DETECTED"
        ),
        "execution_mode": "READ_ONLY",
    }
