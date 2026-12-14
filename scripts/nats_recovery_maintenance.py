"""Isolated administrative maintenance; never run against production.

The caller must serialize topology replacement against maintenance and recovery.
A committed cursor is the deletion boundary, not a broker ACK or drain proof.
"""
import json
from dataclasses import dataclass

from nats_events_contract import ORG_A, ORG_B
from nats_exhaustion import ADVISORY, MAX_SEQUENCE, discover, positive_sequence

DB = {ORG_A: "outbox_a", ORG_B: "outbox_b"}
MISSING_MESSAGE = 10037


def request(client, subject, body=None, allow_missing=False):
    result = client.request(subject, json.dumps(body or {}).encode())
    if not isinstance(result, dict):
        raise ValueError("invalid broker response")
    if "error" in result:
        error = result["error"]
        if (allow_missing and isinstance(error, dict)
                and error.get("code") == 404 and error.get("err_code") == MISSING_MESSAGE):
            return None
        raise ValueError("broker request failed")
    return result


def checkpoint(fixture, org, pin):
    if org not in DB or not isinstance(pin, (list, tuple)) or len(pin) != 3:
        raise ValueError("invalid recovery scope")
    # Database names are fixed fixture mappings; no caller SQL interpolation.
    raw = fixture.sql(DB[org], """SELECT json_build_object(
        'organization',replace(c.organization_id::text,'-',''),
        'pin',json_build_array(c.events_created,c.exhaustion_created,c.consumer_created),
        'cursor',c.last_advisory,'sealed',c.sealed)
        FROM identity.recovery_checkpoint c
        JOIN r_suite.organization_identity m ON m.singleton
            AND m.organization_id=c.organization_id
        WHERE c.consumer='identity';""")
    try:
        row = json.loads(raw)
    except ValueError as error:
        raise ValueError("checkpoint unavailable") from error
    if (not isinstance(row, dict) or row.get("organization") != org
            or row.get("pin") != list(pin) or row.get("sealed") is not False
            or type(row.get("cursor")) is not int or not 0 <= row["cursor"] <= MAX_SEQUENCE):
        raise ValueError("checkpoint scope, pin or state mismatch")
    return row["cursor"]


def topology_info(client, org, pin):
    events = request(client, "$JS.API.STREAM.INFO.EVENTS")
    exhaustion = request(client, "$JS.API.STREAM.INFO.EXHAUSTION")
    consumer = request(client, "$JS.API.CONSUMER.INFO.EVENTS.IDENTITY")
    route = f"rsuite.events.v1.{org}.identity.*.*"
    e, x, c = (r.get("config", {}) for r in (events, exhaustion, consumer))
    if ([r.get("created") for r in (events, exhaustion, consumer)] != list(pin)
            or e.get("name") != "EVENTS" or e.get("subjects") != [route]
            or x.get("name") != "EXHAUSTION" or x.get("subjects") != [ADVISORY]
            or c.get("durable_name") != "IDENTITY" or c.get("filter_subject") != route
            or consumer.get("name") != "IDENTITY" or consumer.get("stream_name") != "EVENTS"
            or c.get("max_deliver") != 5 or c.get("ack_policy") != "explicit"):
        raise ValueError("broker incarnation mismatch")
    return events, exhaustion, consumer


def topology(client, org, pin):
    _, exhaustion, _ = topology_info(client, org, pin)
    state = exhaustion.get("state", {})
    last = state.get("last_seq")
    if type(last) is not int or not 0 <= last <= MAX_SEQUENCE:
        raise ValueError("invalid advisory high watermark")
    return last


def advisory(client, sequence):
    result = request(client, "$JS.API.STREAM.MSG.GET.EXHAUSTION",
                     {"seq": sequence}, allow_missing=True)
    if result is None:
        return None
    message = result.get("message", {})
    if type(message.get("seq")) is not int or message["seq"] != sequence or message.get("subject") != ADVISORY:
        raise ValueError("unexpected advisory response")
    return message


def inspect_next(client, fixture, org, pin):
    """Distinguish retained evidence, observed gaps and current idle state.

    Idle is only a snapshot, not proof no advisory was lost before storage.
    """
    cursor = checkpoint(fixture, org, pin)
    last = topology(client, org, pin)
    if last < cursor or cursor == MAX_SEQUENCE:
        raise ValueError("invalid broker/checkpoint watermark")
    next_sequence = cursor + 1
    if next_sequence > last:
        return "idle"
    if advisory(client, next_sequence) is None:
        return "gap"
    discover(client, org, next_sequence)
    return "ready"


def cleanup_committed(client, fixture, org, pin, sequence):
    """Delete one committed advisory, with exact pin and scope checks."""
    positive_sequence(sequence)
    cursor = checkpoint(fixture, org, pin)
    last = topology(client, org, pin)
    if sequence > cursor or last < cursor:
        raise ValueError("advisory not committed or broker watermark regressed")
    if advisory(client, sequence) is None:
        return "already_absent"
    # Fail closed for malformed evidence or missing original source.
    discover(client, org, sequence)
    # A topology change is not atomic across NATS and PostgreSQL. Recheck
    # immediately before mutation; external administrative fence is required.
    if checkpoint(fixture, org, pin) < sequence or topology(client, org, pin) < sequence:
        raise ValueError("cleanup boundary changed")
    result = request(client, "$JS.API.STREAM.MSG.DELETE.EXHAUSTION",
                     {"seq": sequence}, allow_missing=True)
    if result is None:
        return "already_absent"
    if result.get("success") is not True:
        raise ValueError("advisory deletion unconfirmed")
    if advisory(client, sequence) is not None:
        raise ValueError("advisory deletion not observed")
    return "deleted"


@dataclass(frozen=True)
class CapacitySnapshot:
    source_messages: int
    source_slots: int
    advisory_messages: int
    advisory_last: int
    advisory_slots: int
    advisory_bytes: int
    advisory_byte_headroom: int
    advisory_byte_slots_estimate: int
    saturated: bool
    admission_allowed: bool


def bounded_int(value, minimum=0, maximum=MAX_SEQUENCE):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid bounded capacity metadata")
    return value


def capacity_snapshot(client, org, pin):
    """Read-only signal, not a reservation or guarantee of advisory capture."""
    if org not in DB or not isinstance(pin, (list, tuple)) or len(pin) != 3:
        raise ValueError("invalid recovery scope")
    events, exhaustion, consumer = topology_info(client, org, pin)
    source, config = events["config"], exhaustion["config"]
    # Fixed fixture semantics: do not infer capacity from an eviction-based,
    # expiring or unbounded stream. Reject multiple-consumer topologies too.
    for stream in (source, config):
        if (stream.get("retention") != "limits" or stream.get("discard") != "new"
                or stream.get("storage") != "file" or stream.get("max_age") != 0
                or stream.get("num_replicas") != 1):
            raise ValueError("unexpected capacity policy")
    source_state, state = events["state"], exhaustion["state"]
    if source_state.get("consumer_count") != 1:
        raise ValueError("unexpected source consumer count")
    source_max = bounded_int(source.get("max_msgs"), 1)
    source_count = bounded_int(source_state.get("messages"), 0, source_max)
    maximum = bounded_int(config.get("max_msgs"), 1)
    messages = bounded_int(state.get("messages"), 0, maximum)
    max_bytes = bounded_int(config.get("max_bytes"), 1)
    used_bytes = bounded_int(state.get("bytes"), 0, max_bytes)
    max_message = bounded_int(config.get("max_msg_size"), 1, max_bytes)
    last = bounded_int(state.get("last_seq"), messages)
    slots = maximum - messages
    byte_headroom = max_bytes - used_bytes
    # Deliberately reserve an extra 512 bytes per maximum-size advisory for
    # fixture storage overhead. This is a conservative estimate, not the
    # server's exact storage accounting or a distributed capacity reservation.
    byte_slots = byte_headroom // (max_message + 512)
    effective = min(slots, byte_slots)
    # Reserve one advisory per retained source event, even already resolved
    # ones. This may block unnecessarily but never treats idle as proof of
    # headroom. Multiple workers must be fenced elsewhere.
    return CapacitySnapshot(
        source_messages=source_count, source_slots=source_max-source_count,
        advisory_messages=messages, advisory_last=last, advisory_slots=slots,
        advisory_bytes=used_bytes, advisory_byte_headroom=byte_headroom,
        advisory_byte_slots_estimate=byte_slots, saturated=effective == 0,
        admission_allowed=source_count < source_max and effective > source_count,
    )


def incident_reasons(fixture, org, pin):
    # The query itself binds scope, active pin and generation; no interpolated SQL.
    checkpoint(fixture, org, pin)
    raw = fixture.sql(DB[org], """SELECT json_build_object(
        'reasons',coalesce((SELECT json_agg(i.reason ORDER BY i.reason)
            FROM identity.recovery_incident i WHERE i.organization_id=c.organization_id
              AND i.consumer=c.consumer AND i.generation=c.generation),'[]'::json))
        FROM identity.recovery_checkpoint c
        JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
        WHERE c.consumer='identity' AND NOT c.sealed
          AND c.events_created=:'events' AND c.exhaustion_created=:'exhaustion'
          AND c.consumer_created=:'durable';""",
        variables=dict(zip(("events", "exhaustion", "durable"), pin)))
    try:
        reasons = json.loads(raw)["reasons"]
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("incident state unavailable") from error
    if not isinstance(reasons, list) or any(r not in ("gap", "saturated") for r in reasons):
        raise ValueError("invalid incident state")
    return tuple(reasons)


def observe_incident(client, fixture, org, pin):
    """Persist observations before returning the durable generation latch."""
    cursor = checkpoint(fixture, org, pin)
    snapshot = capacity_snapshot(client, org, pin)
    if snapshot.advisory_last < cursor or cursor == MAX_SEQUENCE:
        raise ValueError("invalid incident observation watermark")
    reasons = []
    if snapshot.saturated:
        reasons.append("saturated")
    if cursor < snapshot.advisory_last and advisory(client, cursor + 1) is None:
        reasons.append("gap")
    for reason in reasons:
        result = fixture.sql(DB[org], """SELECT identity.record_recovery_incident(
            :'org'::uuid,'identity',:'cursor'::bigint,:'high'::bigint,:'reason',
            :'events',:'exhaustion',:'durable');""",
            variables={"org": org, "cursor": str(cursor), "high": str(snapshot.advisory_last),
                       "reason": reason, **dict(zip(("events", "exhaustion", "durable"), pin))})
        if result not in ("recorded", "existing"):
            raise ValueError("incident persistence unconfirmed")
    return incident_reasons(fixture, org, pin)


@dataclass(frozen=True)
class AdmissionStatus:
    capacity: CapacitySnapshot
    incident_latched: bool
    admission_allowed: bool
    activation_pending: bool = False
    maintenance_held: bool = False
    pending_reservation: bool = False


def admission_blockers(fixture, org, pin):
    checkpoint(fixture, org, pin)
    raw = fixture.sql(DB[org], """SELECT json_build_object(
        'activation_pending',identity.recovery_activation_pending(c.organization_id,c.consumer,c.generation),
        'maintenance_held',c.maintenance_hold_id IS NOT NULL,
        'pending_reservation',c.admission_event IS NOT NULL,
        'incident_latched',EXISTS(SELECT 1 FROM identity.recovery_incident i
            WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer
              AND i.generation=c.generation))
        FROM identity.recovery_checkpoint c
        JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
        WHERE c.consumer='identity' AND NOT c.sealed AND c.organization_id=:'org'::uuid
          AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id)
          AND identity.replay_intents_consistent(c.organization_id,c.consumer,c.generation)
          AND c.events_created=:'events' AND c.exhaustion_created=:'exhaustion'
          AND c.consumer_created=:'durable';""",
        variables={"org": org, **dict(zip(("events", "exhaustion", "durable"), pin))})
    try:
        blockers = json.loads(raw)
    except ValueError as error:
        raise ValueError("admission blockers unavailable") from error
    keys = {"activation_pending", "maintenance_held", "pending_reservation", "incident_latched"}
    if (not isinstance(blockers, dict) or set(blockers) != keys
            or any(type(value) is not bool for value in blockers.values())):
        raise ValueError("invalid admission blockers")
    return blockers


def activation_pending(fixture, org, pin):
    return admission_blockers(fixture, org, pin)["activation_pending"]


def admission_status(client, fixture, org, pin):
    """Observe and latch incidents; errors must deny admission, never allow it."""
    reasons = observe_incident(client, fixture, org, pin)
    capacity = capacity_snapshot(client, org, pin)
    # A new saturation between snapshots must not be reported as allowed.
    if capacity.saturated:
        reasons = observe_incident(client, fixture, org, pin)
    blockers = admission_blockers(fixture, org, pin)
    incident = bool(reasons) or blockers["incident_latched"]
    return AdmissionStatus(
        capacity, incident, capacity.admission_allowed and not incident and not any(blockers.values()),
        blockers["activation_pending"], blockers["maintenance_held"], blockers["pending_reservation"])
