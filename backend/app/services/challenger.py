
from typing import Any

def generate_alternative_explanations(
    incident: dict[str, Any],
) -> list[dict[str, Any]]:

    incident_type = str(
        incident.get("incident_type", "")
    ).upper()

    alternatives = []

    if "PORT_SCAN" in incident_type:
        alternatives.append({
            "hypothesis": "AUTHORISED_SECURITY_SCANNING",
            "description": (
                "The observed connection pattern may result "
                "from an authorised vulnerability assessment."
            ),
            "verification_needed": [
                "Check approved scanning schedules.",
                "Identify the originating host and owner.",
                "Compare activity with authorised scan records.",
            ],
        })

    elif "SYN_FLOOD" in incident_type:
        alternatives.append({
            "hypothesis": "LEGITIMATE_TRAFFIC_SPIKE",
            "description": (
                "The traffic spike may result from a legitimate "
                "increase in connection requests."
            ),
            "verification_needed": [
                "Check historical traffic baselines.",
                "Review application traffic and service health.",
                "Correlate with deployment or campaign activity.",
            ],
        })

    return alternatives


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
    alternative_explanations = generate_alternative_explanations(incident)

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

    linked_events = []
    unlinked_count = 0

    for item in evidence_items:
        original_event = item.get("original_event")
        telemetry_event = item.get("telemetry_event")

        if (
            original_event is not None
            and original_event.get("event_id") is not None
        ):
            linked_events.append({
                "reference_type": "NETWORK_EVENT",
                "reference_id": original_event["event_id"],
                "source_ip": original_event.get("source_ip"),
                "destination_ip": original_event.get("destination_ip"),
                "destination_port": original_event.get("destination_port"),
                "protocol": original_event.get("protocol"),
                "flags": original_event.get("flags"),
            })

        elif (
            telemetry_event is not None
            and telemetry_event.get("telemetry_event_id") is not None
        ):
            linked_events.append({
                "reference_type": "TELEMETRY_EVENT",
                "reference_id": telemetry_event["telemetry_event_id"],
                "source_ip": telemetry_event.get("source_ip"),
                "destination_ip": telemetry_event.get("destination_ip"),
                "destination_port": telemetry_event.get("destination_port"),
                "protocol": telemetry_event.get("protocol"),
                "flags": telemetry_event.get("flags"),
            })

        else:
            unlinked_count += 1

    if unlinked_count > 0:
        challenges.append({
            "type": "INCOMPLETE_PROVENANCE",
            "severity": "HIGH",
            "observation": (
                f"{unlinked_count} evidence record(s) do not have "
                "a valid linked original event or telemetry record."
            ),
        })

        unresolved_questions.append(
            "Can the missing original event or telemetry references "
            "be recovered?"
        )

    # Detect conflicting details for the same referenced event.
    event_references = {}

    for event in linked_events:
        reference = (
            event["reference_type"],
            event["reference_id"],
        )

        event_details = {
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get("destination_ip"),
            "destination_port": event.get("destination_port"),
            "protocol": event.get("protocol"),
            "flags": event.get("flags"),
        }

        if reference in event_references:
            if event_references[reference] != event_details:
                challenges.append({
                    "type": "CONFLICTING_EVENT_DETAILS",
                    "severity": "HIGH",
                    "observation": (
                        f"Conflicting details were found for "
                        f"{reference[0]} {reference[1]}."
                    ),
                })

                unresolved_questions.append(
                    f"Which record contains the correct details "
                    f"for {reference[0]} {reference[1]}?"
                )
        else:
            event_references[reference] = event_details

    # Check whether linked evidence relates to incident endpoints.
    for event in linked_events:
        if (
            event.get("source_ip") != incident.get("source_ip")
            or event.get("destination_ip") != incident.get("destination_ip")
        ):
            challenges.append({
                "type": "ENDPOINT_MISMATCH",
                "severity": "HIGH",
                "observation": (
                    f"Event {event['reference_id']} does not match "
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
        "alternative_explanations": alternative_explanations,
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
