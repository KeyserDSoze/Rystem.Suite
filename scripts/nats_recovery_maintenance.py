"""Isolated administrative maintenance; never run against production.

The caller must serialize topology replacement against maintenance and recovery.
A committed cursor is the deletion boundary, not a broker ACK or drain proof.
"""
import base64
import json
import re
import subprocess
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


def mixed_cleanup_evidence(fixture, org, pin, sequence, *, review, fence, hold):
    """Owner-only exact immutable evidence. SQL errors are fail-closed."""
    positive_sequence(sequence)
    if org not in DB or not isinstance(pin, (list, tuple)) or len(pin) != 3:
        raise ValueError("invalid cleanup scope")
    refs = (review, fence, hold)
    if any(not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{32}", ref)
           or ref == "0"*32 for ref in refs):
        raise ValueError("invalid manifest reference")
    try:
        raw = fixture.sql(DB[org], """SELECT identity.inspect_mixed_gap_cleanup(
            :'org'::uuid,'identity',:'review'::uuid,:'fence'::uuid,:'hold'::uuid,
            :'sequence'::bigint,:'events',:'exhaustion',:'durable');""",
            variables={"org": org, "review": review, "fence": fence, "hold": hold,
                       "sequence": str(sequence), **dict(zip(("events","exhaustion","durable"),pin))})
        row = json.loads(raw)
    except (ValueError, AssertionError, subprocess.CalledProcessError) as error:
        raise ValueError("mixed cleanup evidence unavailable") from error
    if not isinstance(row, dict):
        raise ValueError("invalid manifest evidence")
    generation = bounded_int(row.get("generation"), 1)
    cursor = bounded_int(row.get("cursor"))
    high = bounded_int(row.get("high"))
    source_high = bounded_int(row.get("source_high"), 1, 32)
    source = bounded_int(row.get("source_sequence"), 1, source_high)
    sources, bodies, frames = (row.get(k) for k in ("source_sequences","advisory_frames_hex","source_frames_hex"))
    if not cursor < sequence <= high or not 2 <= high-cursor <= 32:
        raise ValueError("invalid mixed cleanup boundary")
    if (not all(isinstance(v,list) for v in (sources,bodies,frames))
            or len(sources) != high-cursor or len(bodies) != len(sources)
            or len(frames) != source_high or sources[0] != 0
            or any(type(n) is not int or not 0 <= n <= source_high for n in sources)):
        raise ValueError("invalid mixed cleanup slots")
    def hex_bytes(value, maximum, minimum=1):
        if (not isinstance(value,str) or not minimum*2 <= len(value) <= maximum*2
                or len(value)%2 or not re.fullmatch(r"[0-9a-f]*",value)):
            raise ValueError("invalid manifest bytes")
        return bytes.fromhex(value)
    decoded_bodies = [hex_bytes(body,4096,0 if n==0 else 1) for n,body in zip(sources,bodies)]
    decoded_frames = [hex_bytes(frame,65636,53) for frame in frames]
    if (any(bool(body) != bool(n) for n,body in zip(sources,decoded_bodies))
            or len(set(n for n in sources if n)) != sum(bool(n) for n in sources)
            or sources[sequence-cursor-1] != source
            or decoded_bodies[sequence-cursor-1] != hex_bytes(row.get("advisory_hex"),4096)
            or decoded_frames[source-1] != hex_bytes(row.get("source_hex"),65636,53)):
        raise ValueError("mixed cleanup slot mismatch")
    return (generation,cursor,high,source_high,tuple(sources),tuple(decoded_bodies),tuple(decoded_frames))


def mixed_broker_snapshot(client, org, pin, evidence):
    """Compare every retained suffix position with its original bytes.
    Already-absent reviewed positions are observations, not proof of deletion.
    """
    _,cursor,high,source_high,sources,bodies,frames = evidence
    events, exhaustion, consumer = topology_info(client,org,pin)
    # Enforce the same finite retention and strict source drain semantics as
    # the scoped recorder. No earlier advisory may remain in the stream.
    for stream in (events,exhaustion):
        config,state = stream["config"],stream["state"]
        if (config.get("retention")!="limits" or config.get("discard")!="new"
                or config.get("storage")!="file" or config.get("max_age")!=0
                or config.get("num_replicas")!=1):
            raise ValueError("unexpected cleanup retention policy")
        maximum = bounded_int(config.get("max_msgs"),1)
        bounded_int(state.get("messages"),0,maximum)
        bounded_int(state.get("bytes"),0,bounded_int(config.get("max_bytes"),1))
    es,xs = events["state"],exhaustion["state"]
    if (bounded_int(es.get("last_seq"))!=source_high or bounded_int(es.get("messages"))!=source_high
            or es.get("consumer_count")!=1 or xs.get("consumer_count")!=0
            or bounded_int(xs.get("last_seq"))!=high
            or consumer["config"].get("deliver_policy")!="all"
            or any(bounded_int(consumer.get(k))!=0 for k in ("num_pending","num_ack_pending","num_waiting"))
            or bounded_int(consumer.get("delivered",{}).get("stream_seq"))!=source_high
            or bounded_int(consumer.get("ack_floor",{}).get("stream_seq"))!=source_high):
        raise ValueError("mixed cleanup source not drained")
    # Compare ALL original source frames, including originally missing
    # positions' independently reviewed source range, not a guessed mapping.
    from nats_exhaustion import retained, validate_frame
    for pos,frame in enumerate(frames,1):
        subject,actual = retained(client,"EVENTS",pos,65636)
        validate_frame(org,subject,actual)
        if actual != frame:
            raise ValueError("mixed cleanup source changed")
    present = []
    for pos,(source,body) in enumerate(zip(sources,bodies),cursor+1):
        message = advisory(client,pos)
        if message is None:
            continue
        if not source:
            raise ValueError("originally missing position became retained")
        try:
            actual = base64.b64decode(message["data"],validate=True)
        except (ValueError,KeyError,TypeError) as error:
            raise ValueError("invalid retained advisory") from error
        if actual != body:
            raise ValueError("mixed cleanup advisory changed")
        event = discover(client,org,pos)
        if event.sequence!=source or event.frame!=frames[source-1]:
            raise ValueError("mixed cleanup retained source changed")
        present.append(pos)
    if bounded_int(xs.get("messages"))!=len(present):
        raise ValueError("mixed cleanup advisory count changed")
    return tuple(present)


def _mixed_progress_query(fixture, org, pin, *, generation, cursor, high, review, fence, hold, retired=False):
    if org not in DB or not isinstance(pin,(list,tuple)) or len(pin)!=3 or type(retired) is not bool:
        raise ValueError("invalid mixed manifest scope")
    generation=bounded_int(generation,1)
    cursor=bounded_int(cursor)
    high=bounded_int(high)
    if not 2 <= high-cursor <= 32:
        raise ValueError("invalid mixed manifest interval")
    for ref in (review,fence,hold):
        if not isinstance(ref,str) or not re.fullmatch(r"[0-9a-f]{32}",ref) or ref=="0"*32:
            raise ValueError("invalid mixed manifest reference")
    try:
        raw=fixture.sql(DB[org],"""SELECT identity.inspect_mixed_gap_progress(
            :'org'::uuid,'identity',:'review'::uuid,:'fence'::uuid,:'hold'::uuid,
            :'generation'::bigint,:'cursor'::bigint,:'high'::bigint,
            :'events',:'exhaustion',:'durable',:'retired'::boolean);""",
            variables={"org":org,"review":review,"fence":fence,"hold":hold,
                       "generation":str(generation),"cursor":str(cursor),"high":str(high),
                       "retired":str(retired).lower(),**dict(zip(("events","exhaustion","durable"),pin))})
        row=json.loads(raw)
    except (ValueError,AssertionError,subprocess.CalledProcessError) as error:
        raise ValueError("mixed manifest progress unavailable") from error
    if (not isinstance(row,dict) or row.get("state") not in (("retired",) if retired else ("held","sealed"))
            or any(type(row.get(k)) is not int or row[k]!=v
                   for k,v in (("generation",generation),("cursor",cursor),("high",high)))):
        raise ValueError("mixed manifest progress boundary mismatch")
    source_high=bounded_int(row.get("source_high"),1,32)
    sources,bodies,frames,flags=(row.get(k) for k in ("source_sequences","advisory_frames_hex",
                                                      "source_frames_hex","observed_absent"))
    if (not all(isinstance(v,list) for v in (sources,bodies,frames,flags))
            or len(sources)!=high-cursor or len(bodies)!=len(sources) or len(flags)!=len(sources)
            or len(frames)!=source_high or sources[0]!=0
            or any(type(n) is not int or not 0<=n<=source_high for n in sources)
            or any(type(flag) is not bool for flag in flags)
            or len(set(n for n in sources if n))!=sum(bool(n) for n in sources)
            or not any(sources) or any(flag and not n for n,flag in zip(sources,flags))
            or (row["state"]!="held" and any(n and not flag for n,flag in zip(sources,flags)))):
        raise ValueError("invalid mixed manifest progress slots")
    def decode_hex(value,minimum,maximum):
        if (not isinstance(value,str) or not minimum*2<=len(value)<=maximum*2
                or len(value)%2 or not re.fullmatch(r"[0-9a-f]*",value)):
            raise ValueError("invalid mixed manifest progress bytes")
        return bytes.fromhex(value)
    decoded_bodies=tuple(decode_hex(body,0 if not n else 1,4096) for n,body in zip(sources,bodies))
    decoded_frames=tuple(decode_hex(frame,53,65636) for frame in frames)
    if any(bool(n)!=bool(body) for n,body in zip(sources,decoded_bodies)):
        raise ValueError("invalid original missing slot")
    evidence=(generation,cursor,high,source_high,tuple(sources),decoded_bodies,decoded_frames)
    return row,evidence


def inspect_mixed_manifest_progress(fixture,org,pin,**boundary):
    """Database-only current or explicitly retired receipt; no authority."""
    return _mixed_progress_query(fixture,org,pin,**boundary)[0]


@dataclass(frozen=True)
class MixedCleanupPlan:
    slots: tuple
    next_action: str
    next_sequence: int | None


def inspect_mixed_cleanup_plan(client,fixture,org,pin,*,generation,cursor,high,review,fence,hold):
    """Read-only bounded next-action recommendation, never an authorization.
    Revalidate source receipts and all live broker evidence twice.
    """
    refs={"review":review,"fence":fence,"hold":hold}
    boundary={"generation":generation,"cursor":cursor,"high":high,**refs}
    row,evidence=_mixed_progress_query(fixture,org,pin,**boundary)
    if row["state"]!="held":
        raise ValueError("mixed cleanup requires held manifest")
    sources=evidence[4]
    first=cursor+1+next(i for i,n in enumerate(sources) if n)
    if mixed_cleanup_evidence(fixture,org,pin,first,**refs)!=evidence:
        raise ValueError("mixed cleanup terminal evidence changed")
    present=mixed_broker_snapshot(client,org,pin,evidence)
    if (_mixed_progress_query(fixture,org,pin,**boundary)!=(row,evidence)
            or mixed_cleanup_evidence(fixture,org,pin,first,**refs)!=evidence
            or mixed_broker_snapshot(client,org,pin,evidence)!=present):
        raise ValueError("mixed cleanup plan changed")
    return classify_mixed_cleanup(cursor,sources,row["observed_absent"],present)


def classify_mixed_cleanup(cursor,sources,flags,present):
    """Pure bounded plan over validated observations, never a command."""
    bounded_int(cursor)
    if (not all(isinstance(v,(tuple,list)) for v in (sources,flags,present))
            or not 2<=len(sources)<=32 or len(flags)!=len(sources)
            or cursor>MAX_SEQUENCE-len(sources) or sources[0]!=0
            or any(type(n) is not int or not 0<=n<=32 for n in sources)
            or any(type(flag) is not bool for flag in flags)
            or not any(sources)
            or len(set(n for n in sources if n))!=sum(bool(n) for n in sources)
            or any(flag and not n for n,flag in zip(sources,flags))
            or any(type(pos) is not int or not cursor<pos<=cursor+len(sources) for pos in present)
            or len(set(present))!=len(present)):
        raise ValueError("invalid mixed cleanup plan shape")
    slots=[]
    for pos,(source,flag) in enumerate(zip(sources,flags),cursor+1):
        if pos in present and (not source or flag):
            raise ValueError("originally missing or observed absent advisory is retained")
        state=("originally_missing" if not source else "retained" if pos in present
               else "absence_recorded" if flag else "absence_unrecorded")
        slots.append((pos,state))
    # Finish an interrupted observation before suggesting another delete.
    for desired,action in (("absence_unrecorded","observe_absence"),("retained","cleanup")):
        for pos,state in slots:
            if state==desired:
                return MixedCleanupPlan(tuple(slots),action,pos)
    return MixedCleanupPlan(tuple(slots),"ready_for_seal_check",None)


def observe_mixed_gap_absence(client,fixture,org,pin,sequence,*,review,fence,hold):
    """Explicitly attest stable absence; never issue a broker deletion."""
    refs={"review":review,"fence":fence,"hold":hold}
    evidence=mixed_cleanup_evidence(fixture,org,pin,sequence,**refs)
    generation,cursor,high=evidence[:3]
    boundary={"generation":generation,"cursor":cursor,"high":high,**refs}
    row,projected=_mixed_progress_query(fixture,org,pin,**boundary)
    if row["state"]!="held" or projected!=evidence:
        raise ValueError("mixed absence progress mismatch")
    present=mixed_broker_snapshot(client,org,pin,evidence)
    if sequence in present or any(flag and cursor+1+i in present for i,flag in enumerate(row["observed_absent"])):
        raise ValueError("mixed absence is not observed")
    if (mixed_cleanup_evidence(fixture,org,pin,sequence,**refs)!=evidence
            or _mixed_progress_query(fixture,org,pin,**boundary)!=(row,evidence)
            or mixed_broker_snapshot(client,org,pin,evidence)!=present):
        raise ValueError("mixed absence evidence changed")
    try:
        result=fixture.sql(DB[org],"""SELECT identity.record_mixed_gap_absence(
            :'org'::uuid,'identity',:'review'::uuid,:'fence'::uuid,:'hold'::uuid,
            :'sequence'::bigint,:'events',:'exhaustion',:'durable');""",
            variables={"org":org,**refs,"sequence":str(sequence),
                       **dict(zip(("events","exhaustion","durable"),pin))})
    except (ValueError,AssertionError,subprocess.CalledProcessError) as error:
        raise ValueError("mixed absence recording failed") from error
    if result not in ("recorded","duplicate"):
        raise ValueError("mixed absence result unavailable")
    after,after_evidence=_mixed_progress_query(fixture,org,pin,**boundary)
    expected_flags=list(row["observed_absent"])
    expected_flags[sequence-cursor-1]=True
    if (after_evidence!=evidence or after!={**row,"observed_absent":expected_flags}
            or mixed_broker_snapshot(client,org,pin,evidence)!=present):
        raise ValueError("mixed absence receipt not reconciled")
    return result


def cleanup_mixed_gap_advisory(client, fixture, org, pin, sequence, *, review, fence, hold):
    """Delete one originally retained, terminal-reviewed slot. Requires an
    independently serialized maintenance/topology barrier through deletion.
    No cursor advance, seal, automatic deletion of other slots or ACK.
    """
    refs = {"review":review,"fence":fence,"hold":hold}
    evidence = mixed_cleanup_evidence(fixture,org,pin,sequence,**refs)
    generation,cursor,high=evidence[:3]
    boundary={"generation":generation,"cursor":cursor,"high":high,**refs}
    row,projected=_mixed_progress_query(fixture,org,pin,**boundary)
    if row["state"]!="held" or projected!=evidence:
        raise ValueError("mixed cleanup progress mismatch")
    present = mixed_broker_snapshot(client,org,pin,evidence)
    if any(flag and cursor+1+i in present for i,flag in enumerate(row["observed_absent"])):
        raise ValueError("recorded absent advisory is retained")
    if (mixed_cleanup_evidence(fixture,org,pin,sequence,**refs)!=evidence
            or _mixed_progress_query(fixture,org,pin,**boundary)!=(row,evidence)
            or mixed_broker_snapshot(client,org,pin,evidence)!=present):
        raise ValueError("mixed cleanup evidence changed")
    if sequence not in present:
        return "already_absent"
    result = request(client,"$JS.API.STREAM.MSG.DELETE.EXHAUSTION",{"seq":sequence},allow_missing=True)
    if result is not None and result.get("success") is not True:
        raise ValueError("mixed advisory deletion unconfirmed")
    remaining = tuple(pos for pos in present if pos!=sequence)
    if (mixed_cleanup_evidence(fixture,org,pin,sequence,**refs)!=evidence
            or _mixed_progress_query(fixture,org,pin,**boundary)!=(row,evidence)
            or mixed_broker_snapshot(client,org,pin,evidence)!=remaining):
        raise ValueError("mixed cleanup outcome not observed")
    return "already_absent" if result is None else "deleted"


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
        'incident_latched',(EXISTS(SELECT 1 FROM identity.recovery_incident i
            WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer
              AND i.generation=c.generation)
            OR identity.mixed_gap_manifest_present(c.organization_id,c.consumer,c.generation)))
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
