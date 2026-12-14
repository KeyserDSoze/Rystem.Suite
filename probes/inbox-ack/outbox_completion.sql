-- Isolated combined candidate only. No migration or relay grant.
-- The exact durable confirmation and leased outbox transition share one
-- database transaction. A sequence or terminal handler receipt alone is
-- not authority. The caller must bind the original generation and pin.
CREATE TABLE identity.outbox_admission_completion (
    organization_id uuid NOT NULL,
    event_id uuid NOT NULL REFERENCES identity.event_outbox(event_id),
    consumer text COLLATE "C" NOT NULL DEFAULT 'identity' CHECK(consumer='identity'),
    lease_generation bigint NOT NULL CHECK(lease_generation>0),
    admission_generation bigint NOT NULL CHECK(admission_generation>0),
    source_sequence bigint NOT NULL CHECK(source_sequence>0),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    PRIMARY KEY (organization_id,event_id),
    UNIQUE (organization_id,consumer,admission_generation,source_sequence),
    FOREIGN KEY (organization_id,consumer,admission_generation,source_sequence)
        REFERENCES identity.admission_confirmation(organization_id,consumer,generation,source_sequence)
);
REVOKE ALL ON identity.outbox_admission_completion FROM PUBLIC;
CREATE TRIGGER outbox_admission_completion_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.outbox_admission_completion
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

CREATE FUNCTION identity.complete_outbox_from_admission_at(
    p_org uuid,p_id uuid,p_frame bytea,p_lease_generation bigint,
    p_admission_generation bigint,p_sequence bigint,p_events text,p_exhaustion text,p_durable text,
    p_retired boolean
) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    historical identity.recovery_retired%ROWTYPE;
    stored identity.event_outbox%ROWTYPE;
    discovered record;
    changed boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'outbox admission completion requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_org IS NULL OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'
       OR p_frame IS NULL OR p_lease_generation IS NULL OR p_lease_generation<1
       OR p_admission_generation IS NULL OR p_admission_generation<1
       OR p_sequence IS NULL OR p_sequence<1 OR p_retired IS NULL THEN
        RAISE EXCEPTION 'invalid outbox admission reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity' FOR UPDATE;
    IF NOT FOUND
       OR NOT identity.maintenance_openings_consistent(p_org,'identity',c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,'identity',c.generation) THEN
        RAISE EXCEPTION 'outbox admission checkpoint conflict' USING ERRCODE='55000';
    END IF;
    IF p_retired THEN
        SELECT q.* INTO historical FROM identity.recovery_retired q
            WHERE q.organization_id=p_org AND q.consumer='identity'
              AND q.generation=p_admission_generation;
        IF NOT FOUND OR c.generation<=p_admission_generation
           OR historical.events_created IS DISTINCT FROM p_events
           OR historical.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR historical.consumer_created IS DISTINCT FROM p_durable
           OR historical.pruned_through IS DISTINCT FROM historical.last_advisory
           OR p_sequence>historical.admission_floor THEN
            RAISE EXCEPTION 'outbox retired admission boundary conflict' USING ERRCODE='55000';
        END IF;
    ELSE
        IF c.generation IS DISTINCT FROM p_admission_generation
           OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR c.consumer_created IS DISTINCT FROM p_durable
           OR p_sequence>c.admission_floor
           OR (c.admission_sequence IS NOT NULL AND c.admission_sequence<=p_sequence) THEN
            RAISE EXCEPTION 'outbox current admission boundary conflict' USING ERRCODE='55000';
        END IF;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM identity.admission_confirmation a
           WHERE a.organization_id=p_org AND a.consumer='identity'
             AND a.generation=p_admission_generation AND a.source_sequence=p_sequence
             AND a.event_id=p_id AND a.frame=p_frame
             AND a.events_created=p_events AND a.exhaustion_created=p_exhaustion
             AND a.consumer_created=p_durable)
       OR EXISTS (SELECT 1 FROM identity.admission_cancellation k
           WHERE k.organization_id=p_org AND k.consumer='identity'
             AND k.generation=p_admission_generation AND k.source_sequence=p_sequence) THEN
        RAISE EXCEPTION 'outbox admission evidence conflict' USING ERRCODE='55000';
    END IF;
    -- Revalidate the event-keyed observation after acquiring the checkpoint
    -- lock. A previously observed reference is not an independent write token.
    SELECT e.* INTO discovered
        FROM identity.inspect_outbox_admission_evidence(p_org,p_id,p_frame) e;
    IF NOT FOUND
       OR discovered.status IS DISTINCT FROM (CASE WHEN p_retired THEN 'retired' ELSE 'current' END)
       OR discovered.admission_generation IS DISTINCT FROM p_admission_generation
       OR discovered.source_sequence IS DISTINCT FROM p_sequence
       OR discovered.events_created IS DISTINCT FROM p_events
       OR discovered.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR discovered.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'outbox admission discovery conflict' USING ERRCODE='55000';
    END IF;
    -- An UPDATE predicate can be evaluated before waiting for an
    -- unchanged tuple lock. Acquire the row explicitly, then sample the
    -- database clock; a lease expiring during the wait is no longer live.
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id FOR UPDATE;
    IF NOT FOUND OR stored.frame IS DISTINCT FROM p_frame
       OR stored.generation IS DISTINCT FROM p_lease_generation
       OR stored.state IS DISTINCT FROM 'leased'
       OR stored.lease_until IS NULL OR stored.lease_until<=clock_timestamp() THEN
        RETURN false;
    END IF;
    WITH updated AS (
        UPDATE identity.event_outbox
           SET state='published',lease_until=NULL,broker_sequence=p_sequence,published_at=clock_timestamp()
         WHERE organization_id=p_org AND event_id=p_id AND frame=p_frame
           AND generation=p_lease_generation AND state='leased' AND lease_until>clock_timestamp()
        RETURNING 1
    )
    SELECT EXISTS(SELECT 1 FROM updated) INTO changed;
    IF changed THEN
        INSERT INTO identity.outbox_admission_completion(organization_id,event_id,lease_generation,
            admission_generation,source_sequence,events_created,exhaustion_created,consumer_created)
        VALUES(p_org,p_id,p_lease_generation,p_admission_generation,p_sequence,p_events,p_exhaustion,p_durable);
    END IF;
    RETURN changed;
END;
$$;
REVOKE ALL ON FUNCTION identity.complete_outbox_from_admission_at(uuid,uuid,bytea,bigint,bigint,bigint,text,text,text,boolean) FROM PUBLIC;

-- The two entry points are deliberately distinct. Retired evidence cannot
-- be accidentally interpreted as a current broker acknowledgement.
CREATE FUNCTION identity.complete_outbox_from_confirmed_admission(
    p_org uuid,p_id uuid,p_frame bytea,p_lease_generation bigint,
    p_admission_generation bigint,p_sequence bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT identity.complete_outbox_from_admission_at(
        p_org,p_id,p_frame,p_lease_generation,p_admission_generation,p_sequence,p_events,p_exhaustion,p_durable,false)
$body$;
REVOKE ALL ON FUNCTION identity.complete_outbox_from_confirmed_admission(uuid,uuid,bytea,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE FUNCTION identity.complete_outbox_from_retired_admission(
    p_org uuid,p_id uuid,p_frame bytea,p_lease_generation bigint,
    p_admission_generation bigint,p_sequence bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT identity.complete_outbox_from_admission_at(
        p_org,p_id,p_frame,p_lease_generation,p_admission_generation,p_sequence,p_events,p_exhaustion,p_durable,true)
$body$;
REVOKE ALL ON FUNCTION identity.complete_outbox_from_retired_admission(uuid,uuid,bytea,bigint,bigint,bigint,text,text,text) FROM PUBLIC;


-- Database-only historical attribution, not an instruction to publish or
-- complete another lease. STABLE gives one statement snapshot for the reads.
CREATE FUNCTION identity.inspect_outbox_admission_completion(p_org uuid,p_id uuid,p_frame bytea)
RETURNS TABLE(lease_generation bigint,admission_generation bigint,source_sequence bigint,
    events_created text,exhaustion_created text,consumer_created text)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    stored identity.event_outbox%ROWTYPE;
    linked identity.outbox_admission_completion%ROWTYPE;
    discovered record;
BEGIN
    IF p_org IS NULL OR p_id IS NULL OR p_frame IS NULL THEN
        RAISE EXCEPTION 'invalid outbox admission observation' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF stored.frame IS DISTINCT FROM p_frame THEN
        RAISE EXCEPTION 'outbox admission frame conflict' USING ERRCODE='55000';
    END IF;
    SELECT l.* INTO linked FROM identity.outbox_admission_completion l
        WHERE l.organization_id=p_org AND l.event_id=p_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF stored.state IS DISTINCT FROM 'published'
       OR stored.generation IS DISTINCT FROM linked.lease_generation
       OR stored.broker_sequence IS DISTINCT FROM linked.source_sequence
       OR NOT EXISTS (SELECT 1 FROM identity.admission_confirmation a
            WHERE a.organization_id=p_org AND a.consumer=linked.consumer
              AND a.generation=linked.admission_generation AND a.source_sequence=linked.source_sequence
              AND a.event_id=p_id AND a.frame=p_frame
              AND a.events_created=linked.events_created AND a.exhaustion_created=linked.exhaustion_created
              AND a.consumer_created=linked.consumer_created)
       OR EXISTS (SELECT 1 FROM identity.admission_cancellation k
            WHERE k.organization_id=p_org AND k.consumer=linked.consumer
              AND k.generation=linked.admission_generation AND k.source_sequence=linked.source_sequence)
       OR NOT EXISTS (SELECT 1 FROM identity.recovery_checkpoint c
            WHERE c.organization_id=p_org AND c.consumer=linked.consumer AND (
                (c.generation=linked.admission_generation AND c.admission_floor>=linked.source_sequence
                 AND (c.admission_sequence IS NULL OR c.admission_sequence>linked.source_sequence)
                 AND c.events_created=linked.events_created AND c.exhaustion_created=linked.exhaustion_created
                 AND c.consumer_created=linked.consumer_created
                 AND identity.maintenance_openings_consistent(p_org,c.consumer,c.maintenance_hold_id)
                 AND identity.replay_intents_consistent(p_org,c.consumer,c.generation))
                OR (c.generation>linked.admission_generation AND EXISTS (
                    SELECT 1 FROM identity.recovery_retired t
                    WHERE t.organization_id=p_org AND t.consumer=linked.consumer
                      AND t.generation=linked.admission_generation AND t.admission_floor>=linked.source_sequence
                      AND t.pruned_through=t.last_advisory
                      AND t.events_created=linked.events_created AND t.exhaustion_created=linked.exhaustion_created
                      AND t.consumer_created=linked.consumer_created)))) THEN
        RAISE EXCEPTION 'outbox admission attribution conflict' USING ERRCODE='55000';
    END IF;
    SELECT e.* INTO discovered FROM identity.inspect_outbox_admission_evidence(p_org,p_id,p_frame) e;
    IF NOT FOUND OR discovered.status NOT IN ('current','retired')
       OR discovered.admission_generation IS DISTINCT FROM linked.admission_generation
       OR discovered.source_sequence IS DISTINCT FROM linked.source_sequence
       OR discovered.events_created IS DISTINCT FROM linked.events_created
       OR discovered.exhaustion_created IS DISTINCT FROM linked.exhaustion_created
       OR discovered.consumer_created IS DISTINCT FROM linked.consumer_created THEN
        RAISE EXCEPTION 'outbox attribution discovery conflict' USING ERRCODE='55000';
    END IF;
    RETURN QUERY SELECT linked.lease_generation,linked.admission_generation,linked.source_sequence,
        linked.events_created,linked.exhaustion_created,linked.consumer_created;
END;
$$;
REVOKE ALL ON FUNCTION identity.inspect_outbox_admission_completion(uuid,uuid,bytea) FROM PUBLIC;


-- Bounded lookup by event identity across retained durable history.
-- No state, lease or broker operation is authorized by this observation.
CREATE INDEX outbox_confirmation_by_event ON identity.admission_confirmation
    (organization_id,consumer,event_id,generation,source_sequence);
CREATE INDEX outbox_cancellation_by_event ON identity.admission_cancellation
    (organization_id,consumer,pending_event,generation,source_sequence);

CREATE INDEX outbox_occupied_by_event ON identity.admission_cancellation
    (organization_id,consumer,occupied_event,generation,source_sequence);

-- A cancellation or occupant is only meaningful at its original exact
-- current or fully retired boundary. This read does not authorize action.
CREATE FUNCTION identity.outbox_admission_position_matches(
    p_org uuid,p_generation bigint,p_sequence bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (SELECT 1 FROM identity.recovery_checkpoint c
        WHERE c.organization_id=p_org AND c.consumer='identity'
          AND p_generation>0 AND p_sequence>0 AND (
            (c.generation=p_generation AND c.admission_floor>=p_sequence
             AND (c.admission_sequence IS NULL OR c.admission_sequence>p_sequence)
             AND c.events_created=p_events AND c.exhaustion_created=p_exhaustion
             AND c.consumer_created=p_durable)
            OR (c.generation>p_generation AND EXISTS (
                SELECT 1 FROM identity.recovery_retired t
                WHERE t.organization_id=p_org AND t.consumer='identity'
                  AND t.generation=p_generation AND t.admission_floor>=p_sequence
                  AND t.pruned_through=t.last_advisory
                  AND t.events_created=p_events AND t.exhaustion_created=p_exhaustion
                  AND t.consumer_created=p_durable))))
$body$;
REVOKE ALL ON FUNCTION identity.outbox_admission_position_matches(uuid,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE FUNCTION identity.inspect_outbox_admission_evidence(p_org uuid,p_id uuid,p_frame bytea)
RETURNS TABLE(status text,admission_generation bigint,source_sequence bigint,
    events_created text,exhaustion_created text,consumer_created text)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    a identity.admission_confirmation%ROWTYPE;
    k identity.admission_cancellation%ROWTYPE;
    t identity.recovery_retired%ROWTYPE;
    stored identity.event_outbox%ROWTYPE;
    confirmations integer := 0;
    cancellations integer := 0;
    occupants integer := 0;
    applied_frame bytea;
    quarantined_frame bytea;
    boundary text;
    found_generation bigint;
    found_sequence bigint;
    found_events text;
    found_exhaustion text;
    found_durable text;
BEGIN
    IF p_org IS NULL OR p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000'
       OR p_frame IS NULL OR octet_length(p_frame) NOT BETWEEN 53 AND 65636
       OR substring(p_frame FROM 1 FOR 4)<>decode('52534501','hex')
       OR substring(p_frame FROM 5 FOR 16)<>uuid_send(p_id)
       OR substring(p_frame FROM 21 FOR 16)<>uuid_send(p_org)
       OR substring(p_frame FROM 37 FOR 1)<>decode('01','hex') THEN
        RAISE EXCEPTION 'invalid outbox admission event' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity';
    IF NOT FOUND
       OR NOT identity.maintenance_openings_consistent(p_org,'identity',c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,'identity',c.generation) THEN
        RAISE EXCEPTION 'outbox admission checkpoint conflict' USING ERRCODE='55000';
    END IF;
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id;
    IF FOUND AND stored.frame IS DISTINCT FROM p_frame THEN
        RAISE EXCEPTION 'outbox event frame conflict' USING ERRCODE='55000';
    END IF;
    -- Terminal history by event key is not admission confirmation. It
    -- independently blocks a first send when no stronger reference exists.
    SELECT i.frame INTO applied_frame FROM identity.event_inbox i
        WHERE i.organization_id=p_org AND i.consumer='identity' AND i.event_id=p_id;
    SELECT q.frame INTO quarantined_frame FROM identity.event_quarantine q
        WHERE q.organization_id=p_org AND q.consumer='identity' AND q.event_id=p_id;
    IF (applied_frame IS NOT NULL AND quarantined_frame IS NOT NULL)
       OR (applied_frame IS NOT NULL AND applied_frame IS DISTINCT FROM p_frame)
       OR (quarantined_frame IS NOT NULL AND quarantined_frame IS DISTINCT FROM p_frame) THEN
        RAISE EXCEPTION 'outbox terminal evidence conflict' USING ERRCODE='55000';
    END IF;
    FOR a IN SELECT q.* FROM identity.admission_confirmation q
        WHERE q.organization_id=p_org AND q.consumer='identity' AND q.event_id=p_id
        ORDER BY q.generation,q.source_sequence LIMIT 2
    LOOP
        confirmations := confirmations+1;
        IF confirmations>1 OR a.frame IS DISTINCT FROM p_frame
           OR EXISTS (SELECT 1 FROM identity.admission_cancellation x
               WHERE x.organization_id=p_org AND x.consumer='identity'
                 AND x.generation=a.generation AND x.source_sequence=a.source_sequence) THEN
            RAISE EXCEPTION 'ambiguous outbox confirmation' USING ERRCODE='55000';
        END IF;
        IF a.generation=c.generation THEN
            IF a.source_sequence>c.admission_floor
               OR (c.admission_sequence IS NOT NULL AND c.admission_sequence<=a.source_sequence)
               OR a.events_created IS DISTINCT FROM c.events_created
               OR a.exhaustion_created IS DISTINCT FROM c.exhaustion_created
               OR a.consumer_created IS DISTINCT FROM c.consumer_created THEN
                RAISE EXCEPTION 'current outbox confirmation conflict' USING ERRCODE='55000';
            END IF;
            boundary := 'current';
        ELSE
            SELECT q.* INTO t FROM identity.recovery_retired q
                WHERE q.organization_id=p_org AND q.consumer='identity' AND q.generation=a.generation;
            IF NOT FOUND OR a.generation>=c.generation
               OR a.source_sequence>t.admission_floor OR t.pruned_through<>t.last_advisory
               OR a.events_created IS DISTINCT FROM t.events_created
               OR a.exhaustion_created IS DISTINCT FROM t.exhaustion_created
               OR a.consumer_created IS DISTINCT FROM t.consumer_created THEN
                RAISE EXCEPTION 'retired outbox confirmation conflict' USING ERRCODE='55000';
            END IF;
            boundary := 'retired';
        END IF;
        found_generation := a.generation;
        found_sequence := a.source_sequence;
        found_events := a.events_created;
        found_exhaustion := a.exhaustion_created;
        found_durable := a.consumer_created;
    END LOOP;
    FOR k IN SELECT q.* FROM identity.admission_cancellation q
        WHERE q.organization_id=p_org AND q.consumer='identity' AND q.pending_event=p_id
        ORDER BY q.generation,q.source_sequence LIMIT 2
    LOOP
        cancellations := cancellations+1;
        IF cancellations>1 OR k.pending_frame IS DISTINCT FROM p_frame
           OR confirmations<>0
           OR NOT identity.outbox_admission_position_matches(p_org,k.generation,k.source_sequence,
               k.events_created,k.exhaustion_created,k.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.admission_confirmation x
               WHERE x.organization_id=p_org AND x.consumer='identity'
                 AND x.generation=k.generation AND x.source_sequence=k.source_sequence) THEN
            RAISE EXCEPTION 'ambiguous outbox cancellation history' USING ERRCODE='55000';
        END IF;
        -- A cancellation observation only blocks autonomous action.
        -- It is not proof of non-publication or authorization to retry.
    END LOOP;
    FOR k IN SELECT q.* FROM identity.admission_cancellation q
        WHERE q.organization_id=p_org AND q.consumer='identity' AND q.occupied_event=p_id
        ORDER BY q.generation,q.source_sequence LIMIT 2
    LOOP
        occupants := occupants+1;
        IF occupants>1 OR k.occupied_frame IS DISTINCT FROM p_frame
           OR confirmations<>0 OR cancellations<>0
           OR NOT identity.outbox_admission_position_matches(p_org,k.generation,k.source_sequence,
               k.events_created,k.exhaustion_created,k.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.admission_confirmation x
               WHERE x.organization_id=p_org AND x.consumer='identity'
                 AND x.generation=k.generation AND x.source_sequence=k.source_sequence) THEN
            RAISE EXCEPTION 'ambiguous outbox occupied evidence' USING ERRCODE='55000';
        END IF;
    END LOOP;
    IF c.admission_event=p_id THEN
        IF c.admission_frame IS DISTINCT FROM p_frame OR confirmations<>0 OR cancellations<>0 OR occupants<>0 THEN
            RAISE EXCEPTION 'outbox pending evidence conflict' USING ERRCODE='55000';
        END IF;
        boundary := 'pending';
    ELSIF occupants=1 THEN
        boundary := 'occupied';
    ELSIF cancellations=1 THEN
        boundary := 'cancelled';
    ELSIF confirmations=0 THEN
        IF applied_frame IS NOT NULL OR quarantined_frame IS NOT NULL THEN
            boundary := 'terminal-only';
        ELSE
            boundary := 'unproven';
        END IF;
    END IF;
    RETURN QUERY SELECT boundary,found_generation,found_sequence,
        found_events,found_exhaustion,found_durable;
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_outbox_admission_evidence(uuid,uuid,bytea) FROM PUBLIC;


-- First admission for an exact live outbox lease. This is a reservation,
-- not a broker acknowledgement; never reconstruct send permission from a
-- previously committed pending reservation. Lock order: checkpoint, outbox.
CREATE FUNCTION identity.reserve_outbox_admission(
    p_org uuid,p_id uuid,p_frame bytea,p_lease_generation bigint,
    p_cursor bigint,p_high bigint,p_count bigint,p_slots bigint,p_budget bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    stored identity.event_outbox%ROWTYPE;
    evidence text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'outbox reservation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_lease_generation IS NULL OR p_lease_generation<1 THEN
        RAISE EXCEPTION 'invalid outbox lease' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity' FOR UPDATE;
    IF NOT FOUND OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'outbox reservation checkpoint conflict' USING ERRCODE='55000';
    END IF;
    -- Match the lock order of recovery finalization: checkpoint, terminal
    -- key, then outbox. The terminal writers use the same event-key lock.
    IF p_id IS NULL OR p_id='00000000-0000-0000-0000-000000000000' THEN
        RAISE EXCEPTION 'invalid outbox event' USING ERRCODE='23514';
    END IF;
    PERFORM identity.lock_inbox_key(p_org,'identity',p_id);
    SELECT e.status INTO evidence FROM identity.inspect_outbox_admission_evidence(p_org,p_id,p_frame) e;
    IF NOT FOUND OR evidence IS DISTINCT FROM 'unproven' THEN
        RAISE EXCEPTION 'outbox admission history blocks reservation' USING ERRCODE='55000';
    END IF;
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id FOR UPDATE;
    IF NOT FOUND OR stored.frame IS DISTINCT FROM p_frame
       OR stored.generation IS DISTINCT FROM p_lease_generation
       OR stored.state IS DISTINCT FROM 'leased'
       OR stored.lease_until IS NULL OR stored.lease_until<=clock_timestamp()
       OR EXISTS (SELECT 1 FROM identity.outbox_admission_completion l
           WHERE l.organization_id=p_org AND l.event_id=p_id) THEN
        RAISE EXCEPTION 'outbox lease lost or inconsistent' USING ERRCODE='55000';
    END IF;
    RETURN identity.reserve_recovery_admission(p_org,'identity',p_cursor,p_high,
        p_count,p_slots,p_budget,p_id,p_frame,p_events,p_exhaustion,p_durable);
END;
$body$;
REVOKE ALL ON FUNCTION identity.reserve_outbox_admission(uuid,uuid,bytea,bigint,bigint,bigint,bigint,bigint,bigint,text,text,text) FROM PUBLIC;


-- Recovery-only selection. Do not spend a lease on an event whose
-- publication is uncertain or whose admission was cancelled.
CREATE FUNCTION identity.claim_confirmed_outbox(p_org uuid,p_seconds integer)
RETURNS SETOF identity.event_outbox
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    stored identity.event_outbox%ROWTYPE;
    evidence text;
    at_time timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'outbox recovery claim requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_seconds IS NULL OR p_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'invalid recovery lease duration' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity' FOR UPDATE;
    IF NOT FOUND
       OR NOT identity.maintenance_openings_consistent(p_org,'identity',c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,'identity',c.generation) THEN
        RAISE EXCEPTION 'outbox recovery checkpoint conflict' USING ERRCODE='55000';
    END IF;
    at_time := clock_timestamp();
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.generation<9223372036854775807
          AND ((o.state='pending' AND o.due_at<=at_time)
               OR (o.state='leased' AND o.lease_until<=at_time))
          AND EXISTS (SELECT 1 FROM identity.admission_confirmation a
              WHERE a.organization_id=p_org AND a.consumer='identity' AND a.event_id=o.event_id)
        ORDER BY o.due_at,o.event_id
        LIMIT 1 FOR UPDATE OF o SKIP LOCKED;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT e.status INTO evidence FROM identity.inspect_outbox_admission_evidence(
        p_org,stored.event_id,stored.frame) e;
    IF NOT FOUND OR evidence NOT IN ('current','retired')
       OR EXISTS (SELECT 1 FROM identity.outbox_admission_completion l
           WHERE l.organization_id=p_org AND l.event_id=stored.event_id) THEN
        RAISE EXCEPTION 'outbox recovery evidence conflict' USING ERRCODE='55000';
    END IF;
    RETURN QUERY UPDATE identity.event_outbox o
        SET state='leased',generation=o.generation+1,
            lease_until=clock_timestamp()+make_interval(secs=>p_seconds)
        WHERE o.organization_id=p_org AND o.event_id=stored.event_id
          AND o.generation=stored.generation
        RETURNING o.*;
END;
$body$;
REVOKE ALL ON FUNCTION identity.claim_confirmed_outbox(uuid,integer) FROM PUBLIC;


-- Explicit first-publication selection, only in the exclusive admitted
-- producer candidate. Missing history is not proof of broker nonpublication.
CREATE FUNCTION identity.claim_unproven_outbox(
    p_org uuid,p_seconds integer,p_events text,p_exhaustion text,p_durable text
) RETURNS SETOF identity.event_outbox
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    stored identity.event_outbox%ROWTYPE;
    evidence text;
    at_time timestamptz;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'outbox first claim requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_seconds IS NULL OR p_seconds NOT BETWEEN 1 AND 300 THEN
        RAISE EXCEPTION 'invalid first publication lease' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity' FOR UPDATE;
    IF NOT FOUND OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR NOT identity.maintenance_openings_consistent(p_org,'identity',c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,'identity',c.generation) THEN
        RAISE EXCEPTION 'outbox first claim checkpoint conflict' USING ERRCODE='55000';
    END IF;
    IF c.sealed OR c.admission_event IS NOT NULL OR c.maintenance_hold_id IS NOT NULL
       OR identity.recovery_activation_pending(p_org,'identity',c.generation)
       OR identity.mixed_gap_manifest_present(p_org,'identity',c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
           AND i.consumer='identity' AND i.generation=c.generation) THEN
        RETURN;
    END IF;
    at_time := clock_timestamp();
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.generation<9223372036854775807
          AND ((o.state='pending' AND o.due_at<=at_time)
               OR (o.state='leased' AND o.lease_until<=at_time))
          AND NOT EXISTS (SELECT 1 FROM identity.admission_confirmation a
              WHERE a.organization_id=p_org AND a.consumer='identity' AND a.event_id=o.event_id)
          AND NOT EXISTS (SELECT 1 FROM identity.admission_cancellation k
              WHERE k.organization_id=p_org AND k.consumer='identity' AND k.pending_event=o.event_id)
          AND NOT EXISTS (SELECT 1 FROM identity.admission_cancellation k
              WHERE k.organization_id=p_org AND k.consumer='identity' AND k.occupied_event=o.event_id)
          AND NOT EXISTS (SELECT 1 FROM identity.event_inbox i
              WHERE i.organization_id=p_org AND i.consumer='identity' AND i.event_id=o.event_id)
          AND NOT EXISTS (SELECT 1 FROM identity.event_quarantine q
              WHERE q.organization_id=p_org AND q.consumer='identity' AND q.event_id=o.event_id)
        ORDER BY o.due_at,o.event_id
        LIMIT 1 FOR UPDATE OF o SKIP LOCKED;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT e.status INTO evidence FROM identity.inspect_outbox_admission_evidence(
        p_org,stored.event_id,stored.frame) e;
    IF NOT FOUND OR evidence IS DISTINCT FROM 'unproven'
       OR EXISTS (SELECT 1 FROM identity.outbox_admission_completion l
           WHERE l.organization_id=p_org AND l.event_id=stored.event_id) THEN
        RAISE EXCEPTION 'outbox first claim evidence conflict' USING ERRCODE='55000';
    END IF;
    RETURN QUERY UPDATE identity.event_outbox o
        SET state='leased',generation=o.generation+1,
            lease_until=clock_timestamp()+make_interval(secs=>p_seconds)
        WHERE o.organization_id=p_org AND o.event_id=stored.event_id
          AND o.generation=stored.generation
        RETURNING o.*;
END;
$body$;
REVOKE ALL ON FUNCTION identity.claim_unproven_outbox(uuid,integer,text,text,text) FROM PUBLIC;


-- Bounded diagnostic page, not a queue lease or globally consistent scan.
CREATE INDEX event_outbox_unpublished_key ON identity.event_outbox(organization_id,event_id)
    WHERE state<>'published';

CREATE FUNCTION identity.inspect_outbox_backlog_page(p_org uuid,p_after uuid,p_limit integer)
RETURNS TABLE(event_id uuid,generation bigint,lease_state text,evidence text)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    at_time timestamptz := statement_timestamp();
BEGIN
    IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 32 THEN
        RAISE EXCEPTION 'invalid backlog page limit' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity m
                    WHERE m.singleton AND m.organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign outbox scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer='identity';
    IF NOT FOUND
       OR NOT identity.maintenance_openings_consistent(p_org,'identity',c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,'identity',c.generation) THEN
        RAISE EXCEPTION 'outbox backlog checkpoint conflict' USING ERRCODE='55000';
    END IF;
    RETURN QUERY
        WITH page AS MATERIALIZED (
            SELECT o.event_id,o.generation,o.state,o.due_at,o.lease_until,o.frame
            FROM identity.event_outbox o
            WHERE o.organization_id=p_org AND o.state<>'published'
                AND (p_after IS NULL OR o.event_id>p_after)
            ORDER BY o.event_id LIMIT p_limit+1
        )
        SELECT p.event_id,p.generation,
            CASE WHEN p.state='pending' AND p.due_at<=at_time THEN 'due'
                 WHEN p.state='pending' THEN 'deferred'
                 WHEN p.state='leased' AND p.lease_until<=at_time THEN 'expired'
                 WHEN p.state='leased' THEN 'active'
                 ELSE 'invalid' END,
            e.status
        FROM page p CROSS JOIN LATERAL
            identity.inspect_outbox_admission_evidence(p_org,p.event_id,p.frame) e
        ORDER BY p.event_id;
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_outbox_backlog_page(uuid,uuid,integer) FROM PUBLIC;
