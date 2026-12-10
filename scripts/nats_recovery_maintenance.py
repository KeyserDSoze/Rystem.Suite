"""Isolated administrative maintenance; never run against production.

The caller must serialize topology replacement against maintenance and recovery.
A committed cursor is the deletion boundary, not a broker ACK or drain proof.
"""
import json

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


def topology(client, org, pin):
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
