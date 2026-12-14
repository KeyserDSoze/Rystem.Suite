-- Isolated inbox candidate. Not a registered migration or runtime grant.
CREATE TABLE identity.event_inbox (
    organization_id uuid NOT NULL REFERENCES r_suite.organization_identity(organization_id),
    consumer text COLLATE "C" NOT NULL CHECK (
        octet_length(consumer) BETWEEN 1 AND 48
        AND consumer ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'),
    event_id uuid NOT NULL CHECK (event_id <> '00000000-0000-0000-0000-000000000000'),
    frame bytea NOT NULL CHECK (
        octet_length(frame) BETWEEN 53 AND 65636
        AND substring(frame FROM 1 FOR 4)=decode('52534501','hex')
        AND substring(frame FROM 5 FOR 16)=uuid_send(event_id)
        AND substring(frame FROM 21 FOR 16)=uuid_send(organization_id)
        AND substring(frame FROM 37 FOR 1)=decode('01','hex')),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, consumer, event_id)
);
REVOKE ALL ON identity.event_inbox FROM PUBLIC;

-- First durable quarantine evidence. This is not a broker ACK or a
-- replay queue; terminal outcomes require the reviewed routine boundary.
CREATE TABLE identity.event_quarantine (
    organization_id uuid NOT NULL REFERENCES r_suite.organization_identity(organization_id),
    consumer text COLLATE "C" NOT NULL CHECK (
        octet_length(consumer) BETWEEN 1 AND 48
        AND consumer ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'),
    event_id uuid NOT NULL CHECK (event_id <> '00000000-0000-0000-0000-000000000000'),
    frame bytea NOT NULL CHECK (
        octet_length(frame) BETWEEN 53 AND 65636
        AND substring(frame FROM 1 FOR 4)=decode('52534501','hex')
        AND substring(frame FROM 5 FOR 16)=uuid_send(event_id)
        AND substring(frame FROM 21 FOR 16)=uuid_send(organization_id)
        AND substring(frame FROM 37 FOR 1)=decode('01','hex')),
    stream_sequence bigint NOT NULL CHECK (stream_sequence > 0),
    delivery_attempt integer NOT NULL CHECK (delivery_attempt BETWEEN 1 AND 5),
    reason text COLLATE "C" NOT NULL CHECK (
        reason='permanent' OR (reason='exhausted' AND delivery_attempt=5)),
    quarantined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,event_id)
);
REVOKE ALL ON identity.event_quarantine FROM PUBLIC;

-- Both terminal routines take the same transaction-scoped lock before
-- checking either table. Hash collisions only serialize unrelated keys.
-- Direct owner DML is outside this candidate's trusted routine boundary.
CREATE FUNCTION identity.lock_inbox_key(p_org uuid,p_consumer text,p_event uuid)
RETURNS void LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog
AS $body$
    SELECT pg_advisory_xact_lock(hashtextextended(
        p_org::text || ':' || p_consumer || ':' || p_event::text,0))
$body$;
REVOKE ALL ON FUNCTION identity.lock_inbox_key(uuid,text,uuid) FROM PUBLIC;

-- The caller owns the transaction: apply the local effect only for 'new',
-- commit both receipt and effect, then acknowledge delivery outside SQL.
-- READ COMMITTED plus VOLATILE ensures the lookup after a conflicting
-- insert gets a fresh snapshot once the competing transaction commits.
CREATE FUNCTION identity.register_inbox(
    p_org uuid, p_consumer text, p_event uuid, p_frame bytea
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    stored bytea;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'inbox requires read committed' USING ERRCODE='25000';
    END IF;
    PERFORM identity.lock_inbox_key(p_org,p_consumer,p_event);
    IF EXISTS (SELECT 1 FROM identity.event_quarantine q
               WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.event_id=p_event) THEN
        RAISE EXCEPTION 'inbox key already quarantined' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.event_inbox(organization_id,consumer,event_id,frame)
        VALUES(p_org,p_consumer,p_event,p_frame)
        ON CONFLICT (organization_id,consumer,event_id) DO NOTHING;
    IF FOUND THEN
        RETURN 'new';
    END IF;
    SELECT i.frame INTO STRICT stored FROM identity.event_inbox i
        WHERE i.organization_id=p_org AND i.consumer=p_consumer AND i.event_id=p_event;
    IF stored IS DISTINCT FROM p_frame THEN
        RAISE EXCEPTION 'inbox event identity collision' USING ERRCODE='23505';
    END IF;
    RETURN 'duplicate';
END;
$body$;
REVOKE ALL ON FUNCTION identity.register_inbox(uuid,text,uuid,bytea) FROM PUBLIC;


CREATE FUNCTION identity.register_quarantine(
    p_org uuid,p_consumer text,p_event uuid,p_frame bytea,
    p_sequence bigint,p_attempt integer,p_reason text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    stored bytea;
    stored_sequence bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'quarantine requires read committed' USING ERRCODE='25000';
    END IF;
    PERFORM identity.lock_inbox_key(p_org,p_consumer,p_event);
    IF EXISTS (SELECT 1 FROM identity.event_inbox i
               WHERE i.organization_id=p_org AND i.consumer=p_consumer AND i.event_id=p_event) THEN
        RAISE EXCEPTION 'inbox key already processed' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.event_quarantine(
        organization_id,consumer,event_id,frame,stream_sequence,delivery_attempt,reason)
        VALUES(p_org,p_consumer,p_event,p_frame,p_sequence,p_attempt,p_reason)
        ON CONFLICT (organization_id,consumer,event_id) DO NOTHING;
    IF FOUND THEN
        RETURN 'new';
    END IF;
    SELECT q.frame,q.stream_sequence INTO STRICT stored,stored_sequence
        FROM identity.event_quarantine q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.event_id=p_event;
    IF stored IS DISTINCT FROM p_frame OR stored_sequence IS DISTINCT FROM p_sequence THEN
        RAISE EXCEPTION 'quarantine event identity collision' USING ERRCODE='23505';
    END IF;
    -- Preserve the first failure classification and attempt, even if a
    -- later valid delivery reaches the same terminal decision differently.
    RETURN 'duplicate';
END;
$body$;
REVOKE ALL ON FUNCTION identity.register_quarantine(uuid,text,uuid,bytea,bigint,integer,text) FROM PUBLIC;


-- Reconciliation does not create an outcome or authorize a broker ACK.
-- Take the same lock as both terminal writers before inspecting state.
CREATE FUNCTION identity.reconcile_inbox(
    p_org uuid,p_consumer text,p_event uuid,p_frame bytea,p_sequence bigint
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    applied_frame bytea;
    quarantined_frame bytea;
    quarantined_sequence bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'reconciliation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_org IS NULL OR p_event IS NULL OR p_consumer IS NULL
       OR p_frame IS NULL OR p_sequence IS NULL OR p_sequence <= 0
       OR p_event='00000000-0000-0000-0000-000000000000'
       OR octet_length(p_consumer) NOT BETWEEN 1 AND 48
       OR p_consumer COLLATE "C" !~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'
       OR octet_length(p_frame) NOT BETWEEN 53 AND 65636
       OR substring(p_frame FROM 1 FOR 4) <> decode('52534501','hex')
       OR substring(p_frame FROM 5 FOR 16) <> uuid_send(p_event)
       OR substring(p_frame FROM 21 FOR 16) <> uuid_send(p_org)
       OR substring(p_frame FROM 37 FOR 1) <> decode('01','hex') THEN
        RAISE EXCEPTION 'invalid reconciliation key' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign reconciliation scope' USING ERRCODE='23503';
    END IF;
    PERFORM identity.lock_inbox_key(p_org,p_consumer,p_event);
    SELECT i.frame INTO applied_frame FROM identity.event_inbox i
        WHERE i.organization_id=p_org AND i.consumer=p_consumer AND i.event_id=p_event;
    SELECT q.frame,q.stream_sequence INTO quarantined_frame,quarantined_sequence
        FROM identity.event_quarantine q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.event_id=p_event;
    IF applied_frame IS NOT NULL AND quarantined_frame IS NOT NULL THEN
        RAISE EXCEPTION 'ambiguous terminal state' USING ERRCODE='55000';
    END IF;
    IF applied_frame IS NOT NULL THEN
        IF applied_frame IS DISTINCT FROM p_frame THEN
            RAISE EXCEPTION 'inbox event identity collision' USING ERRCODE='23505';
        END IF;
        RETURN 'applied';
    END IF;
    IF quarantined_frame IS NOT NULL THEN
        IF quarantined_frame IS DISTINCT FROM p_frame
           OR quarantined_sequence IS DISTINCT FROM p_sequence THEN
            RAISE EXCEPTION 'quarantine event identity collision' USING ERRCODE='23505';
        END IF;
        RETURN 'quarantined';
    END IF;
    RETURN 'missing';
END;
$body$;
REVOKE ALL ON FUNCTION identity.reconcile_inbox(uuid,text,uuid,bytea,bigint) FROM PUBLIC;


-- Trusted retained exhaustion evidence, not a broker ACK or handler replay.
-- Reconciliation acquires the key lock; it is held through registration and
-- the caller's commit, so Missing cannot race another terminal writer.
CREATE FUNCTION identity.resolve_exhausted(
    p_org uuid,p_consumer text,p_event uuid,p_frame bytea,p_sequence bigint
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    outcome text;
BEGIN
    outcome := identity.reconcile_inbox(p_org,p_consumer,p_event,p_frame,p_sequence);
    IF outcome IN ('applied','quarantined') THEN
        RETURN outcome;
    END IF;
    IF outcome <> 'missing' THEN
        RAISE EXCEPTION 'unexpected reconciliation outcome' USING ERRCODE='55000';
    END IF;
    outcome := identity.register_quarantine(
        p_org,p_consumer,p_event,p_frame,p_sequence,5,'exhausted');
    IF outcome <> 'new' THEN
        RAISE EXCEPTION 'unexpected quarantine outcome' USING ERRCODE='55000';
    END IF;
    RETURN 'stored';
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_exhausted(uuid,text,uuid,bytea,bigint) FROM PUBLIC;


-- Owner-enrolled recovery cursor. No implicit initialization or rotation.
-- Creation markers are opaque, exact administrator-reviewed values.
CREATE TABLE identity.recovery_checkpoint (
    organization_id uuid NOT NULL REFERENCES r_suite.organization_identity(organization_id),
    consumer text COLLATE "C" NOT NULL CHECK (
        octet_length(consumer) BETWEEN 1 AND 48
        AND consumer ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'),
    events_created text COLLATE "C" NOT NULL CHECK (
        octet_length(events_created) BETWEEN 20 AND 64),
    exhaustion_created text COLLATE "C" NOT NULL CHECK (
        octet_length(exhaustion_created) BETWEEN 20 AND 64),
    consumer_created text COLLATE "C" NOT NULL CHECK (
        octet_length(consumer_created) BETWEEN 20 AND 64),
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    sealed boolean NOT NULL DEFAULT false,
    last_advisory bigint NOT NULL DEFAULT 0 CHECK (last_advisory >= 0),
    pruned_through bigint NOT NULL DEFAULT 0 CHECK (pruned_through BETWEEN 0 AND last_advisory),
    CHECK (last_advisory - pruned_through <= 8),
    maintenance_hold_id uuid CHECK (maintenance_hold_id<>'00000000-0000-0000-0000-000000000000'),
    admission_floor bigint NOT NULL DEFAULT 0 CHECK (admission_floor >= 0),
    admission_event uuid,
    admission_frame bytea,
    admission_sequence bigint,
    CHECK (
        (admission_event IS NULL AND admission_frame IS NULL AND admission_sequence IS NULL)
        OR (admission_event IS NOT NULL AND admission_frame IS NOT NULL AND admission_sequence IS NOT NULL
            AND admission_event<>'00000000-0000-0000-0000-000000000000'
            AND octet_length(admission_frame) BETWEEN 53 AND 65636
            AND admission_sequence>admission_floor)
    ),
    PRIMARY KEY (organization_id,consumer)
);
REVOKE ALL ON identity.recovery_checkpoint FROM PUBLIC;

-- Bounded suffix of original evidence. Only reviewed routines prune rows.
-- Historical replays outside the suffix fail closed.
CREATE TABLE identity.recovery_journal (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    advisory_sequence bigint NOT NULL CHECK (advisory_sequence > 0),
    event_id uuid NOT NULL CHECK (event_id <> '00000000-0000-0000-0000-000000000000'),
    stream_sequence bigint NOT NULL CHECK (stream_sequence > 0),
    frame bytea NOT NULL CHECK (octet_length(frame) BETWEEN 53 AND 65636),
    outcome text COLLATE "C" NOT NULL CHECK (outcome IN ('stored','applied','quarantined')),
    resolved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation,advisory_sequence),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.recovery_journal FROM PUBLIC;

-- Lock ordering: checkpoint row first, then terminal event key. Callers
-- must not acquire an event lock first and later enter this routine.
CREATE FUNCTION identity.resolve_checkpointed(
    p_org uuid,p_consumer text,p_event uuid,p_frame bytea,p_sequence bigint,
    p_advisory bigint,p_events_created text,p_exhaustion_created text,p_consumer_created text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    cursor_row identity.recovery_checkpoint%ROWTYPE;
    entry identity.recovery_journal%ROWTYPE;
    outcome text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'checkpoint requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_advisory IS NULL OR p_advisory <= 0 THEN
        RAISE EXCEPTION 'invalid advisory sequence' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT c.* INTO cursor_row FROM identity.recovery_checkpoint c
        WHERE c.organization_id=p_org AND c.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR cursor_row.sealed OR cursor_row.events_created IS DISTINCT FROM p_events_created
       OR cursor_row.exhaustion_created IS DISTINCT FROM p_exhaustion_created
       OR cursor_row.consumer_created IS DISTINCT FROM p_consumer_created THEN
        RAISE EXCEPTION 'recovery checkpoint not enrolled or pin mismatch' USING ERRCODE='55000';
    END IF;
    IF p_advisory <= cursor_row.pruned_through THEN
        RAISE EXCEPTION 'recovery replay outside retained suffix' USING ERRCODE='55000';
    END IF;
    IF p_advisory <= cursor_row.last_advisory THEN
        SELECT j.* INTO entry FROM identity.recovery_journal j
            WHERE j.organization_id=p_org AND j.consumer=p_consumer
                AND j.generation=cursor_row.generation AND j.advisory_sequence=p_advisory;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'missing recovery journal evidence' USING ERRCODE='55000';
        END IF;
        IF entry.event_id IS DISTINCT FROM p_event OR entry.frame IS DISTINCT FROM p_frame
           OR entry.stream_sequence IS DISTINCT FROM p_sequence THEN
            RAISE EXCEPTION 'recovery advisory collision' USING ERRCODE='23505';
        END IF;
        outcome := identity.reconcile_inbox(p_org,p_consumer,p_event,p_frame,p_sequence);
        IF (entry.outcome='applied' AND outcome<>'applied')
           OR (entry.outcome IN ('stored','quarantined') AND outcome<>'quarantined') THEN
            RAISE EXCEPTION 'recovery terminal evidence drift' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    -- The preceding branch also protects bigint max from overflow.
    IF p_advisory - 1 <> cursor_row.last_advisory THEN
        RAISE EXCEPTION 'recovery advisory gap' USING ERRCODE='55000';
    END IF;
    outcome := identity.resolve_exhausted(p_org,p_consumer,p_event,p_frame,p_sequence);
    INSERT INTO identity.recovery_journal(
        organization_id,consumer,generation,advisory_sequence,event_id,stream_sequence,frame,outcome)
        VALUES(p_org,p_consumer,cursor_row.generation,p_advisory,p_event,p_sequence,p_frame,outcome);
    -- Advance the explicit replay floor in the same commit as the outcome.
    DELETE FROM identity.recovery_journal j
        WHERE j.organization_id=p_org AND j.consumer=p_consumer
          AND j.generation=cursor_row.generation
          AND j.advisory_sequence<=greatest(0,p_advisory-8);
    UPDATE identity.recovery_checkpoint SET last_advisory=p_advisory,
        pruned_through=greatest(cursor_row.pruned_through,p_advisory-8)
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN outcome;
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_checkpointed(uuid,text,uuid,bytea,bigint,bigint,text,text,text) FROM PUBLIC;


-- Retired generations are never reused. Keep final watermark and prune floor,
-- not full frame history; terminal inbox/quarantine rows remain intact.
CREATE TABLE identity.recovery_retired (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    events_created text COLLATE "C" NOT NULL,
    exhaustion_created text COLLATE "C" NOT NULL,
    consumer_created text COLLATE "C" NOT NULL,
    last_advisory bigint NOT NULL CHECK (last_advisory >= 0),
    pruned_through bigint NOT NULL CHECK (pruned_through=last_advisory),
    admission_floor bigint NOT NULL CHECK (admission_floor>=0),
    retired_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.recovery_retired FROM PUBLIC;


-- Durable first observation per reason and active generation. This is a
-- latch, not a proof of a specific lost event or a repair authorization.
CREATE TABLE identity.recovery_incident (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    reason text COLLATE "C" NOT NULL CHECK (reason IN ('saturated','gap')),
    observed_cursor bigint NOT NULL CHECK (observed_cursor >= 0),
    observed_high bigint NOT NULL CHECK (observed_high >= observed_cursor),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (reason <> 'gap' OR observed_high > observed_cursor),
    PRIMARY KEY (organization_id,consumer,generation,reason),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.recovery_incident FROM PUBLIC;

CREATE FUNCTION identity.record_recovery_incident(
    p_org uuid,p_consumer text,p_cursor bigint,p_high bigint,p_reason text,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'incident requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_reason IS NULL OR p_reason NOT IN ('saturated','gap')
       OR p_cursor IS NULL OR p_cursor<0 OR p_high IS NULL OR p_high<p_cursor
       OR (p_reason='gap' AND p_high=p_cursor) THEN
        RAISE EXCEPTION 'invalid incident observation' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.last_advisory IS DISTINCT FROM p_cursor
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'incident observation no longer matches checkpoint' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_incident(
        organization_id,consumer,generation,reason,observed_cursor,observed_high)
        VALUES(p_org,p_consumer,c.generation,p_reason,p_cursor,p_high)
        ON CONFLICT (organization_id,consumer,generation,reason) DO NOTHING;
    IF FOUND THEN RETURN 'recorded'; END IF;
    RETURN 'existing';
END;
$body$;
REVOKE ALL ON FUNCTION identity.record_recovery_incident(uuid,text,bigint,bigint,text,text,text,text) FROM PUBLIC;

-- Append-only evidence receipt, not permission to clear or admit.
CREATE TABLE identity.recovery_review (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    review_id uuid NOT NULL CHECK (review_id <> '00000000-0000-0000-0000-000000000000'),
    generation bigint NOT NULL CHECK (generation > 0),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    review_cursor bigint NOT NULL CHECK (review_cursor >= 0),
    source_high bigint NOT NULL CHECK (source_high BETWEEN 1 AND 32),
    observed_cursor bigint NOT NULL CHECK (observed_cursor >= 0),
    observed_high bigint NOT NULL CHECK (observed_high BETWEEN observed_cursor AND review_cursor),
    observed_at timestamptz NOT NULL,
    event_ids text[] NOT NULL,
    frames_hex text[] NOT NULL,
    outcomes text[] NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (cardinality(event_ids)=source_high AND cardinality(frames_hex)=source_high
           AND cardinality(outcomes)=source_high),
    PRIMARY KEY (organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.recovery_review FROM PUBLIC;

CREATE FUNCTION identity.reject_recovery_review_mutation() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $body$
BEGIN
    RAISE EXCEPTION 'recovery review is append-only' USING ERRCODE='55000';
END;
$body$;
REVOKE ALL ON FUNCTION identity.reject_recovery_review_mutation() FROM PUBLIC;
CREATE TRIGGER recovery_review_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_review
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Trusted caller supplies canonical retained evidence; PostgreSQL cannot
-- independently attest the broker range or external maintenance fence.
CREATE FUNCTION identity.record_saturation_review(
    p_org uuid,p_consumer text,p_review uuid,p_generation bigint,p_cursor bigint,
    p_observed_cursor bigint,p_observed_high bigint,
    p_events text,p_exhaustion text,p_durable text,p_ids text[],p_frames text[],
    p_require_existing boolean DEFAULT false
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    i identity.recovery_incident%ROWTYPE;
    prior identity.recovery_review%ROWTYPE;
    n integer;
    pos integer;
    outcome text;
    results text[] := ARRAY[]::text[];
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'review requires read committed' USING ERRCODE='25000';
    END IF;
    n := cardinality(p_ids);
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR n IS NULL OR n NOT BETWEEN 1 AND 32
       OR cardinality(p_frames) IS DISTINCT FROM n
       OR array_ndims(p_ids) IS DISTINCT FROM 1 OR array_ndims(p_frames) IS DISTINCT FROM 1
       OR array_lower(p_ids,1) IS DISTINCT FROM 1 OR array_lower(p_frames,1) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'invalid review evidence range' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
      WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.generation IS DISTINCT FROM p_generation
       OR c.last_advisory IS DISTINCT FROM p_cursor OR c.admission_event IS NOT NULL
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'review checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_incident g
      WHERE g.organization_id=p_org AND g.consumer=p_consumer
        AND g.generation=c.generation AND g.reason='gap') THEN
        RAISE EXCEPTION 'gap blocks saturation review' USING ERRCODE='55000';
    END IF;
    SELECT x.* INTO i FROM identity.recovery_incident x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer
        AND x.generation=c.generation AND x.reason='saturated';
    IF NOT FOUND OR i.observed_cursor IS DISTINCT FROM p_observed_cursor
       OR i.observed_high IS DISTINCT FROM p_observed_high OR i.observed_high>c.last_advisory THEN
        RAISE EXCEPTION 'review incident mismatch' USING ERRCODE='55000';
    END IF;
    FOR pos IN 1..n LOOP
        IF p_ids[pos] IS NULL OR p_frames[pos] IS NULL
           OR octet_length(p_frames[pos]) NOT BETWEEN 106 AND 131272
           OR p_frames[pos] COLLATE "C" !~ '^[0-9a-f]+$'
           OR octet_length(p_frames[pos]) % 2 <> 0 THEN
            RAISE EXCEPTION 'invalid review frame' USING ERRCODE='23514';
        END IF;
        outcome := identity.reconcile_inbox(p_org,p_consumer,p_ids[pos]::uuid,
            decode(p_frames[pos],'hex'),pos::bigint);
        IF outcome NOT IN ('applied','quarantined') THEN
            RAISE EXCEPTION 'missing terminal review receipt' USING ERRCODE='55000';
        END IF;
        results := array_append(results,outcome);
    END LOOP;
    SELECT x.* INTO prior FROM identity.recovery_review x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.review_id=p_review;
    IF FOUND THEN
        IF prior.generation IS DISTINCT FROM c.generation
           OR prior.review_cursor IS DISTINCT FROM c.last_advisory
           OR prior.events_created IS DISTINCT FROM p_events
           OR prior.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR prior.consumer_created IS DISTINCT FROM p_durable
           OR prior.observed_cursor IS DISTINCT FROM i.observed_cursor
           OR prior.observed_high IS DISTINCT FROM i.observed_high
           OR prior.observed_at IS DISTINCT FROM i.observed_at
           OR prior.event_ids IS DISTINCT FROM p_ids OR prior.frames_hex IS DISTINCT FROM p_frames
           OR prior.outcomes IS DISTINCT FROM results THEN
            RAISE EXCEPTION 'review identity collision' USING ERRCODE='23505';
        END IF;
        RETURN 'duplicate';
    END IF;
    -- Revalidation must never silently create a new review. The same
    -- checkpoint/event locks and exact comparison guard both paths.
    IF p_require_existing IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'stored review missing' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_review(organization_id,consumer,review_id,generation,
        events_created,exhaustion_created,consumer_created,review_cursor,source_high,
        observed_cursor,observed_high,observed_at,event_ids,frames_hex,outcomes)
    VALUES(p_org,p_consumer,p_review,c.generation,p_events,p_exhaustion,p_durable,
        c.last_advisory,n,i.observed_cursor,i.observed_high,i.observed_at,p_ids,p_frames,results);
    RETURN 'recorded';
END;
$body$;
REVOKE ALL ON FUNCTION identity.record_saturation_review(uuid,text,uuid,bigint,bigint,bigint,bigint,text,text,text,text[],text[],boolean) FROM PUBLIC;

-- Separate evidence receipt for a lost advisory: no inferred event mapping.
CREATE TABLE identity.recovery_gap_review (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    review_id uuid NOT NULL CHECK (review_id<>'00000000-0000-0000-0000-000000000000'),
    generation bigint NOT NULL CHECK (generation>0),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    missing_advisory bigint NOT NULL CHECK (missing_advisory>0),
    advisory_high bigint NOT NULL CHECK (advisory_high>=missing_advisory),
    source_high bigint NOT NULL CHECK (source_high BETWEEN 1 AND 32),
    observed_cursor bigint NOT NULL CHECK (observed_cursor=missing_advisory-1),
    observed_high bigint NOT NULL CHECK (observed_high BETWEEN missing_advisory AND advisory_high),
    observed_at timestamptz NOT NULL,
    event_ids text[] NOT NULL,
    frames_hex text[] NOT NULL,
    outcomes text[] NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (cardinality(event_ids)=source_high AND cardinality(frames_hex)=source_high
           AND cardinality(outcomes)=source_high),
    PRIMARY KEY (organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.recovery_gap_review FROM PUBLIC;
CREATE TRIGGER recovery_gap_review_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_gap_review
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Trusted caller observes a pinned allocated hole and retained source range.
-- SQL attests only durable terminal receipts, never the lost advisory identity.
CREATE FUNCTION identity.record_gap_review(
    p_org uuid,p_consumer text,p_review uuid,p_generation bigint,p_cursor bigint,
    p_observed_cursor bigint,p_observed_high bigint,p_advisory_high bigint,
    p_events text,p_exhaustion text,p_durable text,p_ids text[],p_frames text[],
    p_require_existing boolean DEFAULT false
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    i identity.recovery_incident%ROWTYPE;
    prior identity.recovery_gap_review%ROWTYPE;
    n integer;
    pos integer;
    outcome text;
    results text[] := ARRAY[]::text[];
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'review requires read committed' USING ERRCODE='25000';
    END IF;
    n := cardinality(p_ids);
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_cursor IS NULL OR p_cursor<0 OR p_advisory_high IS NULL OR p_advisory_high<=p_cursor
       OR n IS NULL OR n NOT BETWEEN 1 AND 32
       OR cardinality(p_frames) IS DISTINCT FROM n
       OR array_ndims(p_ids) IS DISTINCT FROM 1 OR array_ndims(p_frames) IS DISTINCT FROM 1
       OR array_lower(p_ids,1) IS DISTINCT FROM 1 OR array_lower(p_frames,1) IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'invalid review evidence range' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
      WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.generation IS DISTINCT FROM p_generation
       OR c.last_advisory IS DISTINCT FROM p_cursor OR c.admission_event IS NOT NULL OR n<c.admission_floor
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'review checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT x.* INTO i FROM identity.recovery_incident x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer
        AND x.generation=c.generation AND x.reason='gap';
    IF NOT FOUND OR i.observed_cursor IS DISTINCT FROM p_observed_cursor
       OR i.observed_high IS DISTINCT FROM p_observed_high
       OR i.observed_cursor<>c.last_advisory OR i.observed_high>p_advisory_high THEN
        RAISE EXCEPTION 'review incident mismatch' USING ERRCODE='55000';
    END IF;
    FOR pos IN 1..n LOOP
        IF p_ids[pos] IS NULL OR p_frames[pos] IS NULL
           OR octet_length(p_frames[pos]) NOT BETWEEN 106 AND 131272
           OR p_frames[pos] COLLATE "C" !~ '^[0-9a-f]+$'
           OR octet_length(p_frames[pos]) % 2 <> 0 THEN
            RAISE EXCEPTION 'invalid review frame' USING ERRCODE='23514';
        END IF;
        outcome := identity.reconcile_inbox(p_org,p_consumer,p_ids[pos]::uuid,
            decode(p_frames[pos],'hex'),pos::bigint);
        IF outcome NOT IN ('applied','quarantined') THEN
            RAISE EXCEPTION 'missing terminal review receipt' USING ERRCODE='55000';
        END IF;
        results := array_append(results,outcome);
    END LOOP;
    SELECT x.* INTO prior FROM identity.recovery_gap_review x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.review_id=p_review;
    IF FOUND THEN
        IF prior.generation IS DISTINCT FROM c.generation
           OR prior.missing_advisory IS DISTINCT FROM c.last_advisory+1
           OR prior.advisory_high IS DISTINCT FROM p_advisory_high
           OR prior.events_created IS DISTINCT FROM p_events
           OR prior.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR prior.consumer_created IS DISTINCT FROM p_durable
           OR prior.observed_cursor IS DISTINCT FROM i.observed_cursor
           OR prior.observed_high IS DISTINCT FROM i.observed_high
           OR prior.observed_at IS DISTINCT FROM i.observed_at
           OR prior.event_ids IS DISTINCT FROM p_ids OR prior.frames_hex IS DISTINCT FROM p_frames
           OR prior.outcomes IS DISTINCT FROM results THEN
            RAISE EXCEPTION 'review identity collision' USING ERRCODE='23505';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF p_require_existing IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'stored gap review missing' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_gap_review(organization_id,consumer,review_id,generation,
        events_created,exhaustion_created,consumer_created,missing_advisory,advisory_high,source_high,
        observed_cursor,observed_high,observed_at,event_ids,frames_hex,outcomes)
    VALUES(p_org,p_consumer,p_review,c.generation,p_events,p_exhaustion,p_durable,
        c.last_advisory+1,p_advisory_high,n,i.observed_cursor,i.observed_high,i.observed_at,p_ids,p_frames,results);
    RETURN 'recorded';
END;
$body$;
REVOKE ALL ON FUNCTION identity.record_gap_review(uuid,text,uuid,bigint,bigint,bigint,bigint,bigint,text,text,text,text[],text[],boolean) FROM PUBLIC;

-- Caller must independently fence admissions and attest broker drain.
-- This routine establishes a database-side fence only.
CREATE FUNCTION identity.seal_recovery_checkpoint(
    p_org uuid,p_consumer text,p_final bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    entries bigint;
    highest bigint;
    lowest bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'seal requires read committed' USING ERRCODE='25000';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.last_advisory IS DISTINCT FROM p_final
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'seal identity or watermark mismatch' USING ERRCODE='55000';
    END IF;
    IF NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'inconsistent current replay intent lifecycle' USING ERRCODE='55000';
    END IF;
    IF identity.recovery_activation_pending(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'rotated generation activation pending' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_incident i
               WHERE i.organization_id=p_org AND i.consumer=p_consumer
                 AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'unresolved recovery incident' USING ERRCODE='55000';
    END IF;
    IF c.admission_event IS NOT NULL THEN
        RAISE EXCEPTION 'unconfirmed producer admission' USING ERRCODE='55000';
    END IF;
    SELECT count(*),coalesce(max(j.advisory_sequence),0),coalesce(min(j.advisory_sequence),0)
        INTO entries,highest,lowest
        FROM identity.recovery_journal j
        WHERE j.organization_id=p_org AND j.consumer=p_consumer AND j.generation=c.generation;
    IF entries<>c.last_advisory-c.pruned_through
       OR highest<>(CASE WHEN entries=0 THEN 0 ELSE c.last_advisory END)
       OR lowest<>(CASE WHEN entries=0 THEN 0 ELSE c.pruned_through+1 END) THEN
        RAISE EXCEPTION 'incomplete recovery journal' USING ERRCODE='55000';
    END IF;
    UPDATE identity.recovery_checkpoint SET sealed=true
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN 'sealed';
END;
$body$;
REVOKE ALL ON FUNCTION identity.seal_recovery_checkpoint(uuid,text,bigint,text,text,text) FROM PUBLIC;

-- Trusted owner records an independently established maintenance fence.
-- The fence identifier is an attestation reference, not a broker lock.
-- Resolve and seal atomically; never reopen admission in this generation.
CREATE TABLE identity.recovery_resolution (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL CHECK (fence_id <> '00000000-0000-0000-0000-000000000000'),
    final_cursor bigint NOT NULL CHECK (final_cursor >= 0),
    resolved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    UNIQUE (organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer,review_id)
        REFERENCES identity.recovery_review(organization_id,consumer,review_id)
);
REVOKE ALL ON identity.recovery_resolution FROM PUBLIC;
CREATE TRIGGER recovery_resolution_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_resolution
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- An audited rotation leaves the next generation held until explicit
-- activation. The prior resolution is immutable; absence of an exact
-- matching activation is a durable fail-closed admission barrier.
CREATE TABLE identity.recovery_activation (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 1),
    previous_generation bigint NOT NULL CHECK (previous_generation=generation-1),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL,
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    FOREIGN KEY (organization_id,consumer,previous_generation)
        REFERENCES identity.recovery_resolution(organization_id,consumer,generation)
);
REVOKE ALL ON identity.recovery_activation FROM PUBLIC;
CREATE TRIGGER recovery_activation_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_activation
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

CREATE FUNCTION identity.recovery_activation_pending(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_resolution x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer
          AND x.generation=CASE WHEN p_generation>1 THEN p_generation-1 ELSE 0 END
          AND NOT EXISTS (
            SELECT 1 FROM identity.recovery_activation a
            JOIN identity.recovery_checkpoint c ON c.organization_id=a.organization_id
              AND c.consumer=a.consumer AND c.generation=a.generation
            WHERE a.organization_id=x.organization_id AND a.consumer=x.consumer
              AND a.generation=p_generation AND a.previous_generation=x.generation
              AND a.review_id=x.review_id AND a.fence_id=x.fence_id
              AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
              AND a.consumer_created=c.consumer_created))
$body$;
REVOKE ALL ON FUNCTION identity.recovery_activation_pending(uuid,text,bigint) FROM PUBLIC;

-- Trusted operator maintains the independent broker fence and checks the
-- exact fresh empty topology. This commit opens DB admission only, not ACLs.
CREATE FUNCTION identity.activate_rotated_generation(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_previous bigint,p_final bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    x identity.recovery_resolution%ROWTYPE;
    a identity.recovery_activation%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'activation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_previous IS NULL OR p_previous<1 OR p_previous>=9223372036854775807
       OR p_final IS NULL OR p_final<0 THEN
        RAISE EXCEPTION 'invalid activation reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
      WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_previous+1 OR c.sealed
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'activation checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_gap_resolution g
        WHERE g.organization_id=p_org AND g.consumer=p_consumer AND g.generation=p_previous) THEN
        RAISE EXCEPTION 'gap generation requires explicit gap activation' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO x FROM identity.recovery_resolution q
      JOIN identity.recovery_retired t ON t.organization_id=q.organization_id
        AND t.consumer=q.consumer AND t.generation=q.generation
      JOIN identity.recovery_review r ON r.organization_id=q.organization_id
        AND r.consumer=q.consumer AND r.review_id=q.review_id
      WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_previous
        AND t.last_advisory=q.final_cursor AND t.pruned_through=t.last_advisory
        AND r.generation=t.generation AND r.review_cursor=t.last_advisory
        AND r.events_created=t.events_created AND r.exhaustion_created=t.exhaustion_created
        AND r.consumer_created=t.consumer_created
        AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
        AND t.consumer_created<>c.consumer_created
        AND identity.saturation_retired_resolution_matches(t.organization_id,t.consumer,t.generation);
    IF NOT FOUND OR x.final_cursor IS DISTINCT FROM p_final THEN
        RAISE EXCEPTION 'activation resolution mismatch' USING ERRCODE='55000';
    END IF;
    IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence THEN
        RAISE EXCEPTION 'activation identity collision' USING ERRCODE='23505';
    END IF;
    SELECT q.* INTO a FROM identity.recovery_activation q
      WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=c.generation;
    IF FOUND THEN
        IF a.previous_generation IS DISTINCT FROM p_previous OR a.review_id IS DISTINCT FROM p_review
           OR a.fence_id IS DISTINCT FROM p_fence OR a.events_created IS DISTINCT FROM p_events
           OR a.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR a.consumer_created IS DISTINCT FROM p_durable THEN
            RAISE EXCEPTION 'activation audit mismatch' USING ERRCODE='55000';
        END IF;
        IF NOT identity.saturation_activation_matches(p_org,p_consumer,c.generation) THEN
            RAISE EXCEPTION 'saturation activation audit mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.last_advisory<>0 OR c.pruned_through<>0 OR c.admission_floor<>0 OR c.admission_event IS NOT NULL
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                   AND i.consumer=p_consumer AND i.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
                   AND j.consumer=p_consumer AND j.generation=c.generation) THEN
        RAISE EXCEPTION 'fresh generation not empty' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_activation(organization_id,consumer,generation,previous_generation,
        review_id,fence_id,events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,c.generation,p_previous,p_review,p_fence,p_events,p_exhaustion,p_durable);
    RETURN 'activated';
END;
$body$;
REVOKE ALL ON FUNCTION identity.activate_rotated_generation(uuid,text,uuid,uuid,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE FUNCTION identity.resolve_saturation_and_seal(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_generation bigint,p_cursor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    i identity.recovery_incident%ROWTYPE;
    r identity.recovery_review%ROWTYPE;
    prior identity.recovery_resolution%ROWTYPE;
    pos integer;
    outcome text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'resolution requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000' THEN
        RAISE EXCEPTION 'invalid review or maintenance fence reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT x.* INTO c FROM identity.recovery_checkpoint x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_generation
       OR c.last_advisory IS DISTINCT FROM p_cursor OR c.admission_event IS NOT NULL
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'resolution checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT x.* INTO prior FROM identity.recovery_resolution x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=c.generation;
    IF FOUND THEN
        IF prior.review_id IS DISTINCT FROM p_review OR prior.fence_id IS DISTINCT FROM p_fence
           OR prior.final_cursor IS DISTINCT FROM p_cursor THEN
            RAISE EXCEPTION 'resolution identity collision' USING ERRCODE='23505';
        END IF;
        IF NOT c.sealed OR EXISTS (SELECT 1 FROM identity.recovery_incident g
            WHERE g.organization_id=p_org AND g.consumer=p_consumer AND g.generation=c.generation) THEN
            RAISE EXCEPTION 'resolution state drift' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.sealed OR EXISTS (SELECT 1 FROM identity.recovery_incident g
        WHERE g.organization_id=p_org AND g.consumer=p_consumer
          AND g.generation=c.generation AND g.reason='gap') THEN
        RAISE EXCEPTION 'sealed generation or gap blocks resolution' USING ERRCODE='55000';
    END IF;
    SELECT x.* INTO r FROM identity.recovery_review x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.review_id=p_review;
    IF NOT FOUND OR r.generation IS DISTINCT FROM c.generation
       OR r.review_cursor IS DISTINCT FROM c.last_advisory
       OR r.events_created IS DISTINCT FROM c.events_created
       OR r.exhaustion_created IS DISTINCT FROM c.exhaustion_created
       OR r.consumer_created IS DISTINCT FROM c.consumer_created
       OR r.source_high<c.admission_floor
       OR r.source_high NOT BETWEEN 1 AND 32
       OR cardinality(r.event_ids) IS DISTINCT FROM r.source_high
       OR cardinality(r.frames_hex) IS DISTINCT FROM r.source_high
       OR cardinality(r.outcomes) IS DISTINCT FROM r.source_high THEN
        RAISE EXCEPTION 'resolution review mismatch' USING ERRCODE='55000';
    END IF;
    SELECT x.* INTO i FROM identity.recovery_incident x
      WHERE x.organization_id=p_org AND x.consumer=p_consumer
        AND x.generation=c.generation AND x.reason='saturated';
    IF NOT FOUND OR i.observed_cursor IS DISTINCT FROM r.observed_cursor
       OR i.observed_high IS DISTINCT FROM r.observed_high
       OR i.observed_at IS DISTINCT FROM r.observed_at
       OR i.observed_high>c.last_advisory THEN
        RAISE EXCEPTION 'resolution incident mismatch' USING ERRCODE='55000';
    END IF;
    FOR pos IN 1..r.source_high::integer LOOP
        outcome := identity.reconcile_inbox(p_org,p_consumer,r.event_ids[pos]::uuid,
            decode(r.frames_hex[pos],'hex'),pos::bigint);
        IF outcome NOT IN ('applied','quarantined') OR outcome IS DISTINCT FROM r.outcomes[pos] THEN
            RAISE EXCEPTION 'resolution terminal evidence drift' USING ERRCODE='55000';
        END IF;
    END LOOP;
    INSERT INTO identity.recovery_resolution(organization_id,consumer,generation,review_id,fence_id,final_cursor)
        VALUES(p_org,p_consumer,c.generation,p_review,p_fence,c.last_advisory);
    DELETE FROM identity.recovery_incident x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer
          AND x.generation=c.generation AND x.reason='saturated';
    -- The checkpoint lock is still held; a failing seal rolls back both
    -- the audit insert and latch removal. No admission window exists.
    RETURN identity.seal_recovery_checkpoint(p_org,p_consumer,p_cursor,p_events,p_exhaustion,p_durable);
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_saturation_and_seal(uuid,text,uuid,uuid,bigint,bigint,text,text,text) FROM PUBLIC;

-- Requires a committed seal and independently reviewed fresh topology.
-- No partial repinning: all three creation markers must be fresh.
CREATE FUNCTION identity.rotate_recovery_checkpoint(
    p_org uuid,p_consumer text,p_final bigint,
    p_events text,p_exhaustion text,p_durable text,
    p_new_events text,p_new_exhaustion text,p_new_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'rotation requires read committed' USING ERRCODE='25000';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR NOT c.sealed OR c.last_advisory IS DISTINCT FROM p_final
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR c.generation=9223372036854775807 THEN
        RAISE EXCEPTION 'rotation requires exact sealed generation' USING ERRCODE='55000';
    END IF;
    IF NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'inconsistent current replay intent lifecycle' USING ERRCODE='55000';
    END IF;
    IF NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id) THEN
        RAISE EXCEPTION 'rotation maintenance evidence mismatch' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_resolution x WHERE x.organization_id=p_org
           AND x.consumer=p_consumer AND x.generation=c.generation)
       AND NOT identity.saturation_resolution_matches(p_org,p_consumer,c.generation,c.last_advisory,
           c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created) THEN
        RAISE EXCEPTION 'saturation rotation evidence mismatch' USING ERRCODE='55000';
    END IF;
    -- Gap retirement has a separate exact audit and must carry the same hold
    -- across rotation. The new generation will require separate activation.
    IF EXISTS (SELECT 1 FROM identity.recovery_gap_resolution x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=c.generation) THEN
        IF NOT identity.gap_resolution_matches(p_org,p_consumer,c.generation,c.last_advisory,
               c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created)
           OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
           OR NOT EXISTS (SELECT 1 FROM identity.recovery_gap_resolution x
                WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=c.generation
                  AND x.hold_id=c.maintenance_hold_id) THEN
            RAISE EXCEPTION 'gap rotation evidence mismatch' USING ERRCODE='55000';
        END IF;
    END IF;
    IF identity.recovery_activation_pending(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'rotated generation activation pending' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_incident i
               WHERE i.organization_id=p_org AND i.consumer=p_consumer
                 AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'unresolved recovery incident' USING ERRCODE='55000';
    END IF;
    IF c.admission_event IS NOT NULL THEN
        RAISE EXCEPTION 'unconfirmed producer admission' USING ERRCODE='55000';
    END IF;
    IF p_new_events IS NULL OR p_new_exhaustion IS NULL OR p_new_durable IS NULL
       OR octet_length(p_new_events) NOT BETWEEN 20 AND 64
       OR octet_length(p_new_exhaustion) NOT BETWEEN 20 AND 64
       OR octet_length(p_new_durable) NOT BETWEEN 20 AND 64 THEN
        RAISE EXCEPTION 'invalid creation markers' USING ERRCODE='23514';
    END IF;
    IF p_new_events=c.events_created OR p_new_exhaustion=c.exhaustion_created
       OR p_new_durable=c.consumer_created OR EXISTS (
        SELECT 1 FROM identity.recovery_retired r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer
          AND (r.events_created=p_new_events OR r.exhaustion_created=p_new_exhaustion
               OR r.consumer_created=p_new_durable)) THEN
        RAISE EXCEPTION 'reused recovery incarnation' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_retired(
        organization_id,consumer,generation,events_created,exhaustion_created,consumer_created,last_advisory,pruned_through,admission_floor)
        VALUES(p_org,p_consumer,c.generation,c.events_created,c.exhaustion_created,c.consumer_created,c.last_advisory,c.last_advisory,c.admission_floor);
    DELETE FROM identity.recovery_journal j
        WHERE j.organization_id=p_org AND j.consumer=p_consumer AND j.generation=c.generation;
    UPDATE identity.recovery_checkpoint SET generation=c.generation+1,
        events_created=p_new_events,exhaustion_created=p_new_exhaustion,
        consumer_created=p_new_durable,last_advisory=0,pruned_through=0,sealed=false,admission_floor=0
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN 'rotated';
END;
$body$;
REVOKE ALL ON FUNCTION identity.rotate_recovery_checkpoint(uuid,text,bigint,text,text,text,text,text,text) FROM PUBLIC;


-- An explicit operator hold survives generation rotation. It is not
-- evidence that already admitted or in-flight broker work has stopped.
CREATE TABLE identity.maintenance_hold (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    hold_id uuid NOT NULL CHECK (hold_id<>'00000000-0000-0000-0000-000000000000'),
    generation bigint NOT NULL CHECK (generation>0),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    held_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,hold_id),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.maintenance_hold FROM PUBLIC;
CREATE TRIGGER maintenance_hold_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.maintenance_hold
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();


CREATE TABLE identity.maintenance_release (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    hold_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    released_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,hold_id),
    FOREIGN KEY (organization_id,consumer,hold_id)
        REFERENCES identity.maintenance_hold(organization_id,consumer,hold_id)
);
REVOKE ALL ON identity.maintenance_release FROM PUBLIC;
CREATE TRIGGER maintenance_release_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.maintenance_release
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- One statement snapshot: every unreleased opening must be the current
-- pointer, and a non-null pointer must have an exact unreleased opening
-- bound to the current or a fully retired generation. No repair or grant.
CREATE FUNCTION identity.maintenance_openings_consistent(p_org uuid,p_consumer text,p_active uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
        WHERE c.organization_id=p_org AND c.consumer=p_consumer
          AND c.maintenance_hold_id IS NOT DISTINCT FROM p_active
          AND NOT EXISTS (
            SELECT 1 FROM identity.maintenance_hold h
            WHERE h.organization_id=c.organization_id AND h.consumer=c.consumer
              AND h.hold_id IS DISTINCT FROM p_active
              AND NOT EXISTS (SELECT 1 FROM identity.maintenance_release r
                WHERE r.organization_id=h.organization_id AND r.consumer=h.consumer AND r.hold_id=h.hold_id))
          AND (p_active IS NULL OR EXISTS (
            SELECT 1 FROM identity.maintenance_hold h
            WHERE h.organization_id=c.organization_id AND h.consumer=c.consumer AND h.hold_id=p_active
              AND h.generation>0 AND h.generation<=c.generation
              AND NOT EXISTS (SELECT 1 FROM identity.maintenance_release r
                WHERE r.organization_id=h.organization_id AND r.consumer=h.consumer AND r.hold_id=h.hold_id)
              AND ((h.generation=c.generation AND h.events_created=c.events_created
                    AND h.exhaustion_created=c.exhaustion_created AND h.consumer_created=c.consumer_created)
                OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                  WHERE t.organization_id=c.organization_id AND t.consumer=c.consumer
                    AND t.generation=h.generation AND t.generation<c.generation
                    AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                    AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))))
    )
$body$;
REVOKE ALL ON FUNCTION identity.maintenance_openings_consistent(uuid,text,uuid) FROM PUBLIC;

CREATE FUNCTION identity.open_maintenance_hold(
    p_org uuid,p_consumer text,p_hold uuid,p_generation bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    h identity.maintenance_hold%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'maintenance hold requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_generation IS NULL OR p_generation<1 THEN
        RAISE EXCEPTION 'invalid maintenance reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.generation IS DISTINCT FROM p_generation
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'maintenance checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    -- A valid-looking pointer alone is insufficient; check the complete
    -- unreleased opening invariant only after acquiring the checkpoint lock.
    IF NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id) THEN
        RAISE EXCEPTION 'inconsistent maintenance opening evidence' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO h FROM identity.maintenance_hold q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.hold_id=p_hold;
    IF FOUND THEN
        IF c.maintenance_hold_id IS DISTINCT FROM p_hold OR h.generation<>p_generation
           OR h.events_created IS DISTINCT FROM p_events OR h.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR h.consumer_created IS DISTINCT FROM p_durable THEN
            RAISE EXCEPTION 'maintenance reference collision' USING ERRCODE='23505';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.maintenance_hold_id IS NOT NULL THEN
        RAISE EXCEPTION 'another maintenance hold active' USING ERRCODE='23505';
    END IF;
    INSERT INTO identity.maintenance_hold(organization_id,consumer,hold_id,generation,
        events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,p_hold,p_generation,p_events,p_exhaustion,p_durable);
    UPDATE identity.recovery_checkpoint SET maintenance_hold_id=p_hold
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN 'held';
END;
$body$;
REVOKE ALL ON FUNCTION identity.open_maintenance_hold(uuid,text,uuid,bigint,text,text,text) FROM PUBLIC;


-- Owner attests an independent external barrier. Only database admission
-- is released; no worker credential or broker state is changed.
CREATE FUNCTION identity.release_maintenance_hold(
    p_org uuid,p_consumer text,p_hold uuid,p_generation bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    h identity.maintenance_hold%ROWTYPE;
    r identity.maintenance_release%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'maintenance release requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_generation IS NULL OR p_generation<1 THEN
        RAISE EXCEPTION 'invalid maintenance reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.generation IS DISTINCT FROM p_generation
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'maintenance checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    -- A valid-looking pointer alone is insufficient; check the complete
    -- unreleased opening invariant only after acquiring the checkpoint lock.
    IF NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id) THEN
        RAISE EXCEPTION 'inconsistent maintenance opening evidence' USING ERRCODE='55000';
    END IF;
    IF NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'inconsistent current replay intent lifecycle' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO h FROM identity.maintenance_hold q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.hold_id=p_hold;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'maintenance reference collision' USING ERRCODE='23505';
    END IF;
    IF h.generation>c.generation OR
       (h.generation=c.generation AND (h.events_created<>c.events_created
          OR h.exhaustion_created<>c.exhaustion_created OR h.consumer_created<>c.consumer_created))
       OR (h.generation<c.generation AND NOT EXISTS (
          SELECT 1 FROM identity.recovery_retired t WHERE t.organization_id=p_org
            AND t.consumer=p_consumer AND t.generation=h.generation
            AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
            AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory)) THEN
        RAISE EXCEPTION 'maintenance opening evidence mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO r FROM identity.maintenance_release q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.hold_id=p_hold;
    IF FOUND THEN
        IF c.maintenance_hold_id IS NOT NULL OR r.generation<>p_generation
           OR r.events_created<>p_events OR r.exhaustion_created<>p_exhaustion OR r.consumer_created<>p_durable THEN
            RAISE EXCEPTION 'maintenance release collision' USING ERRCODE='23505';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.maintenance_hold_id IS DISTINCT FROM p_hold THEN
        RAISE EXCEPTION 'maintenance reference collision' USING ERRCODE='23505';
    END IF;
    IF c.admission_event IS NOT NULL OR identity.recovery_activation_pending(p_org,p_consumer,c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                   AND i.consumer=p_consumer AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'maintenance release blocked by durable work' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.maintenance_release(organization_id,consumer,hold_id,generation,
        events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,p_hold,p_generation,p_events,p_exhaustion,p_durable);
    UPDATE identity.recovery_checkpoint SET maintenance_hold_id=NULL
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN 'released';
END;
$body$;
REVOKE ALL ON FUNCTION identity.release_maintenance_hold(uuid,text,uuid,bigint,text,text,text) FROM PUBLIC;

-- Single outstanding publication reservation for the scoped generation.
-- The trusted caller supplies freshly reviewed capacity and source watermark.
-- A reservation is committed before the broker side effect and never expires.
CREATE FUNCTION identity.reserve_recovery_admission(
    p_org uuid,p_consumer text,p_cursor bigint,p_source_high bigint,
    p_source_count bigint,p_source_slots bigint,p_budget bigint,
    p_event uuid,p_frame bytea,p_events text,p_exhaustion text,p_durable text
) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    next_sequence bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'admission requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_cursor IS NULL OR p_cursor<0 OR p_source_high IS NULL
       OR p_source_high<0 OR p_source_high=9223372036854775807
       OR p_source_count IS NULL OR p_source_count<0 OR p_source_count>p_source_high
       OR p_source_slots IS NULL OR p_source_slots<=0
       OR p_budget IS NULL OR p_budget<=p_source_count
       OR p_event IS NULL OR p_event='00000000-0000-0000-0000-000000000000'
       OR p_frame IS NULL OR octet_length(p_frame) NOT BETWEEN 53 AND 65636
       OR substring(p_frame FROM 1 FOR 4)<>decode('52534501','hex')
       OR substring(p_frame FROM 5 FOR 16)<>uuid_send(p_event)
       OR substring(p_frame FROM 21 FOR 16)<>uuid_send(p_org)
       OR substring(p_frame FROM 37 FOR 1)<>decode('01','hex') THEN
        RAISE EXCEPTION 'invalid admission observation or frame' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.last_advisory IS DISTINCT FROM p_cursor
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR c.admission_event IS NOT NULL OR c.maintenance_hold_id IS NOT NULL
       OR p_source_high<c.admission_floor THEN
        RAISE EXCEPTION 'admission unavailable or stale observation' USING ERRCODE='55000';
    END IF;
    -- A valid-looking pointer alone is insufficient; check the complete
    -- unreleased opening invariant only after acquiring the checkpoint lock.
    IF NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id) THEN
        RAISE EXCEPTION 'inconsistent maintenance opening evidence' USING ERRCODE='55000';
    END IF;
    IF NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'inconsistent current replay intent lifecycle' USING ERRCODE='55000';
    END IF;
    IF identity.recovery_activation_pending(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'rotated generation activation pending' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_incident i
               WHERE i.organization_id=p_org AND i.consumer=p_consumer
                 AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'unresolved recovery incident' USING ERRCODE='55000';
    END IF;
    next_sequence := p_source_high+1;
    UPDATE identity.recovery_checkpoint SET admission_event=p_event,
        admission_frame=p_frame,admission_sequence=next_sequence
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN next_sequence;
END;
$body$;
REVOKE ALL ON FUNCTION identity.reserve_recovery_admission(uuid,text,bigint,bigint,bigint,bigint,bigint,uuid,bytea,text,text,text) FROM PUBLIC;

-- Exact committed confirmation is independent of terminal handler receipts.
CREATE TABLE identity.admission_confirmation (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    source_sequence bigint NOT NULL CHECK (source_sequence>0),
    event_id uuid NOT NULL CHECK (event_id<>'00000000-0000-0000-0000-000000000000'),
    frame bytea NOT NULL CHECK (octet_length(frame) BETWEEN 53 AND 65636
        AND substring(frame FROM 1 FOR 4)=decode('52534501','hex')
        AND substring(frame FROM 5 FOR 16)=uuid_send(event_id)
        AND substring(frame FROM 21 FOR 16)=uuid_send(organization_id)
        AND substring(frame FROM 37 FOR 1)=decode('01','hex')),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    confirmed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation,source_sequence),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.admission_confirmation FROM PUBLIC;
CREATE TRIGGER admission_confirmation_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.admission_confirmation
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Only trusted confirmed retained publication evidence permits completion.
-- Transport uncertainty deliberately leaves the reservation intact.
CREATE FUNCTION identity.confirm_recovery_admission(
    p_org uuid,p_consumer text,p_event uuid,p_frame bytea,p_sequence bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'admission requires read committed' USING ERRCODE='25000';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.admission_event IS NULL
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'admission missing or pin mismatch' USING ERRCODE='55000';
    END IF;
    IF c.admission_event IS DISTINCT FROM p_event
       OR c.admission_frame IS DISTINCT FROM p_frame
       OR c.admission_sequence IS DISTINCT FROM p_sequence THEN
        RAISE EXCEPTION 'admission confirmation collision' USING ERRCODE='23505';
    END IF;
    IF NOT identity.pending_replay_matches(p_org,p_consumer,c.generation,p_sequence) THEN
        RAISE EXCEPTION 'pending replay intent mismatch' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.admission_cancellation x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer
          AND x.generation=c.generation AND x.source_sequence=p_sequence) THEN
        RAISE EXCEPTION 'contradictory admission finalization' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.admission_confirmation(organization_id,consumer,generation,source_sequence,
        event_id,frame,events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,c.generation,p_sequence,p_event,p_frame,p_events,p_exhaustion,p_durable);
    UPDATE identity.recovery_checkpoint SET admission_floor=p_sequence,
        admission_event=NULL,admission_frame=NULL,admission_sequence=NULL
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN 'confirmed';
END;
$body$;
REVOKE ALL ON FUNCTION identity.confirm_recovery_admission(uuid,text,uuid,bytea,bigint,text,text,text) FROM PUBLIC;


-- An explicit administrative cancellation records the exact conflicting
-- source evidence. It is not a terminal event receipt or proof that the
-- original event may be discarded. Retention of this audit is independent
-- of recovery journal pruning.
CREATE TABLE identity.admission_cancellation (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    source_sequence bigint NOT NULL CHECK (source_sequence > 0),
    pending_event uuid NOT NULL,
    pending_frame bytea NOT NULL CHECK (octet_length(pending_frame) BETWEEN 53 AND 65636),
    occupied_event uuid NOT NULL CHECK (occupied_event <> pending_event),
    occupied_frame bytea NOT NULL CHECK (octet_length(occupied_frame) BETWEEN 53 AND 65636),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    cancelled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation,source_sequence),
    FOREIGN KEY (organization_id,consumer)
        REFERENCES identity.recovery_checkpoint(organization_id,consumer)
);
REVOKE ALL ON identity.admission_cancellation FROM PUBLIC;
CREATE TRIGGER admission_cancellation_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.admission_cancellation
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Trusted caller verifies the exact occupied source sequence under the
-- pinned broker topology. Every original publish must have used the
-- expected-last-sequence header; a late attempt can no longer append there.
-- Never cancel based on timeout, an absent message or a high watermark alone.
CREATE FUNCTION identity.cancel_fenced_admission(
    p_org uuid,p_consumer text,p_event uuid,p_frame bytea,p_sequence bigint,
    p_occupied uuid,p_occupied_frame bytea,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'cancellation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_event IS NULL OR p_occupied IS NULL OR p_occupied=p_event
       OR p_occupied='00000000-0000-0000-0000-000000000000'
       OR p_sequence IS NULL OR p_sequence<=0
       OR p_occupied_frame IS NULL OR octet_length(p_occupied_frame) NOT BETWEEN 53 AND 65636
       OR substring(p_occupied_frame FROM 1 FOR 4)<>decode('52534501','hex')
       OR substring(p_occupied_frame FROM 5 FOR 16)<>uuid_send(p_occupied)
       OR substring(p_occupied_frame FROM 21 FOR 16)<>uuid_send(p_org)
       OR substring(p_occupied_frame FROM 37 FOR 1)<>decode('01','hex') THEN
        RAISE EXCEPTION 'invalid occupied sequence evidence' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT r.* INTO c FROM identity.recovery_checkpoint r
        WHERE r.organization_id=p_org AND r.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.admission_event IS NULL
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable THEN
        RAISE EXCEPTION 'admission missing or pin mismatch' USING ERRCODE='55000';
    END IF;
    IF c.admission_event IS DISTINCT FROM p_event
       OR c.admission_frame IS DISTINCT FROM p_frame
       OR c.admission_sequence IS DISTINCT FROM p_sequence THEN
        RAISE EXCEPTION 'admission cancellation collision' USING ERRCODE='23505';
    END IF;
    IF NOT identity.pending_replay_matches(p_org,p_consumer,c.generation,p_sequence) THEN
        RAISE EXCEPTION 'pending replay intent mismatch' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.admission_confirmation x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer
          AND x.generation=c.generation AND x.source_sequence=p_sequence) THEN
        RAISE EXCEPTION 'contradictory admission finalization' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.admission_cancellation(
        organization_id,consumer,generation,source_sequence,pending_event,pending_frame,
        occupied_event,occupied_frame,events_created,exhaustion_created,consumer_created)
        VALUES(p_org,p_consumer,c.generation,p_sequence,p_event,p_frame,p_occupied,p_occupied_frame,
            p_events,p_exhaustion,p_durable);
    UPDATE identity.recovery_checkpoint SET admission_floor=p_sequence,
        admission_event=NULL,admission_frame=NULL,admission_sequence=NULL
        WHERE organization_id=p_org AND consumer=p_consumer;
    RETURN 'cancelled';
END;
$body$;
REVOKE ALL ON FUNCTION identity.cancel_fenced_admission(uuid,text,uuid,bytea,bigint,uuid,bytea,text,text,text) FROM PUBLIC;


-- One explicit replay intent per reserved generation/position. A commit
-- does not imply a broker send occurred, succeeded or may be repeated.
CREATE TABLE identity.pending_replay_intent (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    source_sequence bigint NOT NULL CHECK (source_sequence>0),
    cursor bigint NOT NULL CHECK (cursor>=0),
    hold_id uuid NOT NULL,
    event_id uuid NOT NULL CHECK (event_id<>'00000000-0000-0000-0000-000000000000'),
    frame bytea NOT NULL CHECK (octet_length(frame) BETWEEN 53 AND 65636
        AND substring(frame FROM 1 FOR 4)=decode('52534501','hex')
        AND substring(frame FROM 5 FOR 16)=uuid_send(event_id)
        AND substring(frame FROM 21 FOR 16)=uuid_send(organization_id)
        AND substring(frame FROM 37 FOR 1)=decode('01','hex')),
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    authorized_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation,source_sequence),
    FOREIGN KEY (organization_id,consumer,hold_id)
        REFERENCES identity.maintenance_hold(organization_id,consumer,hold_id)
);
REVOKE ALL ON identity.pending_replay_intent FROM PUBLIC;
CREATE TRIGGER pending_replay_intent_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.pending_replay_intent
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Caller independently fences other producers/topology and checks stable
-- broker capacity/unallocated position. SQL rechecks only durable state.
CREATE FUNCTION identity.authorize_pending_replay(
    p_org uuid,p_consumer text,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_sequence bigint,p_event uuid,p_frame bytea,p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'replay intent requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_generation IS NULL OR p_generation<1 OR p_cursor IS NULL OR p_cursor<0
       OR p_sequence IS NULL OR p_sequence<1 OR p_event IS NULL OR p_frame IS NULL THEN
        RAISE EXCEPTION 'invalid replay reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.generation IS DISTINCT FROM p_generation
       OR c.last_advisory IS DISTINCT FROM p_cursor
       OR c.maintenance_hold_id IS DISTINCT FROM p_hold
       OR c.admission_sequence IS DISTINCT FROM p_sequence
       OR c.admission_event IS DISTINCT FROM p_event OR c.admission_frame IS DISTINCT FROM p_frame
       OR c.events_created IS DISTINCT FROM p_events
       OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR identity.recovery_activation_pending(p_org,p_consumer,c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                    AND i.consumer=p_consumer AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'replay checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    IF NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'inconsistent current replay intent lifecycle' USING ERRCODE='55000';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.pending_replay_intent i WHERE i.organization_id=p_org
        AND i.consumer=p_consumer AND i.generation=p_generation AND i.source_sequence=p_sequence)
       OR EXISTS (SELECT 1 FROM identity.admission_confirmation i WHERE i.organization_id=p_org
        AND i.consumer=p_consumer AND i.generation=p_generation AND i.source_sequence=p_sequence)
       OR EXISTS (SELECT 1 FROM identity.admission_cancellation i WHERE i.organization_id=p_org
        AND i.consumer=p_consumer AND i.generation=p_generation AND i.source_sequence=p_sequence) THEN
        RAISE EXCEPTION 'replay already authorized or finalized' USING ERRCODE='55000';
    END IF;
    IF identity.reconcile_inbox(p_org,p_consumer,p_event,p_frame,p_sequence) IS DISTINCT FROM 'missing' THEN
        RAISE EXCEPTION 'terminal receipt blocks replay' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.pending_replay_intent(organization_id,consumer,generation,source_sequence,cursor,
        hold_id,event_id,frame,events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,p_generation,p_sequence,p_cursor,p_hold,p_event,p_frame,p_events,p_exhaustion,p_durable);
    RETURN 'authorized';
END;
$body$;
REVOKE ALL ON FUNCTION identity.authorize_pending_replay(uuid,text,uuid,bigint,bigint,bigint,uuid,bytea,text,text,text) FROM PUBLIC;


-- A gap has no recoverable advisory identity. Preserve the last genuinely
-- processed cursor, separately record the one missing position, and never
-- manufacture a recovery journal row.
-- Immutable original mixed suffix. Zero/empty is an absent position.
CREATE TABLE identity.recovery_mixed_gap_manifest (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL CHECK (fence_id<>'00000000-0000-0000-0000-000000000000'),
    hold_id uuid NOT NULL,
    original_cursor bigint NOT NULL CHECK (original_cursor>=0),
    advisory_high bigint NOT NULL CHECK (advisory_high>original_cursor AND advisory_high-original_cursor BETWEEN 2 AND 32),
    source_sequences bigint[] NOT NULL,
    advisory_frames_hex text[] NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    UNIQUE (organization_id,consumer,review_id),
    CHECK (cardinality(source_sequences)=advisory_high-original_cursor
       AND cardinality(advisory_frames_hex)=cardinality(source_sequences)),
    FOREIGN KEY (organization_id,consumer,review_id)
        REFERENCES identity.recovery_gap_review(organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer,hold_id)
        REFERENCES identity.maintenance_hold(organization_id,consumer,hold_id)
);
REVOKE ALL ON identity.recovery_mixed_gap_manifest FROM PUBLIC;
CREATE TRIGGER recovery_mixed_gap_manifest_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_mixed_gap_manifest
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

CREATE FUNCTION identity.mixed_gap_entries_valid(
    p_sources bigint[],p_bodies text[],p_ids text[],p_length bigint
) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    pos integer;
    seq bigint;
    body text;
    advisory jsonb;
    seen_sources bigint[] := ARRAY[]::bigint[];
    seen_ids text[] := ARRAY[]::text[];
BEGIN
    IF p_length IS NULL OR p_length NOT BETWEEN 2 AND 32
       OR cardinality(p_sources) IS DISTINCT FROM p_length
       OR cardinality(p_bodies) IS DISTINCT FROM p_length
       OR array_ndims(p_sources) IS DISTINCT FROM 1 OR array_ndims(p_bodies) IS DISTINCT FROM 1
       OR array_lower(p_sources,1) IS DISTINCT FROM 1 OR array_lower(p_bodies,1) IS DISTINCT FROM 1
       OR cardinality(p_ids) IS NULL OR cardinality(p_ids) NOT BETWEEN 1 AND 32
       OR array_ndims(p_ids) IS DISTINCT FROM 1 OR array_lower(p_ids,1) IS DISTINCT FROM 1
       OR p_sources[1] IS DISTINCT FROM 0 THEN RETURN false; END IF;
    FOR pos IN 1..p_length::integer LOOP
        seq:=p_sources[pos];
        body:=p_bodies[pos];
        IF seq IS NULL OR body IS NULL OR seq<0 OR seq>cardinality(p_ids) THEN RETURN false; END IF;
        IF seq=0 THEN
            IF body<>'' THEN RETURN false; END IF;
        ELSE
            IF octet_length(body) NOT BETWEEN 2 AND 8192 OR octet_length(body)%2<>0
               OR body COLLATE "C" !~ '^[0-9a-f]+
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL CHECK (fence_id<>'00000000-0000-0000-0000-000000000000'),
    hold_id uuid NOT NULL,
    final_cursor bigint NOT NULL CHECK (final_cursor>=0),
    missing_advisory bigint NOT NULL CHECK (missing_advisory>0 AND missing_advisory-1=final_cursor),
    missing_advisory_high bigint NOT NULL CHECK (missing_advisory_high>=missing_advisory
        AND missing_advisory_high-missing_advisory BETWEEN 0 AND 31),
    source_high bigint NOT NULL CHECK (source_high BETWEEN 1 AND 32),
    resolved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    UNIQUE (organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer,review_id)
        REFERENCES identity.recovery_gap_review(organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer,hold_id)
        REFERENCES identity.maintenance_hold(organization_id,consumer,hold_id)
);
REVOKE ALL ON identity.recovery_gap_resolution FROM PUBLIC;
CREATE TRIGGER recovery_gap_resolution_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_gap_resolution
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Shared immutable evidence comparison against a named generation boundary.
-- Does not observe live broker state or re-authorize a maintenance action.
CREATE FUNCTION identity.gap_resolution_matches(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_floor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_gap_resolution x
        JOIN identity.recovery_gap_review r ON r.organization_id=x.organization_id
          AND r.consumer=x.consumer AND r.review_id=x.review_id
        JOIN identity.maintenance_hold h ON h.organization_id=x.organization_id
          AND h.consumer=x.consumer AND h.hold_id=x.hold_id
        WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=p_generation
          AND x.final_cursor=p_cursor AND x.missing_advisory-1=p_cursor
          AND x.source_high>=p_floor AND x.source_high=r.source_high
          AND r.generation=x.generation AND r.missing_advisory=x.missing_advisory
          AND r.advisory_high=x.missing_advisory_high
          AND x.missing_advisory_high>=x.missing_advisory
          AND x.missing_advisory_high-x.missing_advisory BETWEEN 0 AND 31
          AND r.observed_high BETWEEN x.missing_advisory AND x.missing_advisory_high
          AND r.observed_cursor=x.final_cursor
          AND (CASE WHEN x.mixed_suffix THEN
                 identity.mixed_gap_manifest_matches(p_org,p_consumer,x.generation,x.review_id,x.fence_id,
                     x.hold_id,x.final_cursor,x.missing_advisory_high)
               ELSE NOT EXISTS (SELECT 1 FROM identity.recovery_mixed_gap_manifest m
                   WHERE m.organization_id=x.organization_id AND m.consumer=x.consumer AND m.generation=x.generation)
               END)
          AND r.events_created=p_events AND r.exhaustion_created=p_exhaustion AND r.consumer_created=p_durable
          AND cardinality(r.event_ids)=x.source_high AND cardinality(r.frames_hex)=x.source_high
          AND cardinality(r.outcomes)=x.source_high
          AND array_ndims(r.event_ids)=1 AND array_ndims(r.frames_hex)=1 AND array_ndims(r.outcomes)=1
          AND array_lower(r.event_ids,1)=1 AND array_lower(r.frames_hex,1)=1 AND array_lower(r.outcomes,1)=1
          AND array_position(r.outcomes,NULL) IS NULL AND r.outcomes <@ ARRAY['applied','quarantined']::text[]
          AND ((h.generation=x.generation AND h.events_created=p_events
                  AND h.exhaustion_created=p_exhaustion AND h.consumer_created=p_durable)
              OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                  WHERE t.organization_id=x.organization_id AND t.consumer=x.consumer
                    AND t.generation=h.generation AND t.generation<x.generation
                    AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                    AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_resolution z
              WHERE z.organization_id=x.organization_id AND z.consumer=x.consumer AND z.generation=x.generation))
$body$;
REVOKE ALL ON FUNCTION identity.gap_resolution_matches(uuid,text,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

-- Trusted operator must maintain independent external fencing and prove the
-- exact pinned source and consumer drain, with no retained advisory suffix.
-- Shared trusted-owner seal implementation. p_high is an explicit
-- attestation that EVERY allocated advisory after p_cursor through that
-- bound is absent, independently verified by the scoped broker adapter.
-- The old cursor is never advanced and no missing identity is invented.
CREATE FUNCTION identity.resolve_missing_gap_interval(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_high bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    r identity.recovery_gap_review%ROWTYPE;
    prior identity.recovery_gap_resolution%ROWTYPE;
    status text;
    has_manifest boolean;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'gap resolution requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_generation IS NULL OR p_generation<1 OR p_cursor IS NULL OR p_cursor<0
       OR p_cursor=9223372036854775807 OR p_high IS NULL OR p_high<=p_cursor
       OR p_high-p_cursor NOT BETWEEN 1 AND 32 THEN
        RAISE EXCEPTION 'invalid gap resolution reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_generation OR c.last_advisory IS DISTINCT FROM p_cursor
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable OR c.admission_event IS NOT NULL
       OR c.maintenance_hold_id IS DISTINCT FROM p_hold
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR identity.recovery_activation_pending(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'gap resolution checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO prior FROM identity.recovery_gap_resolution q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=c.generation;
    IF FOUND THEN
        IF prior.review_id IS DISTINCT FROM p_review OR prior.fence_id IS DISTINCT FROM p_fence
           OR prior.hold_id IS DISTINCT FROM p_hold OR prior.final_cursor IS DISTINCT FROM p_cursor
           OR prior.missing_advisory_high IS DISTINCT FROM p_high THEN
            RAISE EXCEPTION 'gap resolution collision' USING ERRCODE='23505';
        END IF;
        IF NOT c.sealed OR NOT identity.gap_resolution_matches(p_org,p_consumer,c.generation,c.last_advisory,
                c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                AND i.consumer=p_consumer AND i.generation=c.generation) THEN
            RAISE EXCEPTION 'gap resolution state mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.sealed OR EXISTS (SELECT 1 FROM identity.recovery_resolution x WHERE x.organization_id=p_org
           AND x.consumer=p_consumer AND x.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
           AND i.consumer=p_consumer AND i.generation=c.generation AND i.reason<>'gap') THEN
        RAISE EXCEPTION 'another resolution or incident blocks gap seal' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO r FROM identity.recovery_gap_review q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.review_id=p_review;
    IF NOT FOUND OR r.generation<>c.generation OR r.missing_advisory-1<>p_cursor
       OR r.advisory_high<>p_high OR r.observed_high NOT BETWEEN r.missing_advisory AND p_high
       OR r.source_high<c.admission_floor THEN
        RAISE EXCEPTION 'missing gap interval review mismatch' USING ERRCODE='55000';
    END IF;
    SELECT EXISTS (SELECT 1 FROM identity.recovery_mixed_gap_manifest m
        WHERE m.organization_id=p_org AND m.consumer=p_consumer AND m.generation=p_generation) INTO has_manifest;
    IF has_manifest AND NOT identity.mixed_gap_manifest_matches(p_org,p_consumer,p_generation,p_review,
        p_fence,p_hold,p_cursor,p_high) THEN
        RAISE EXCEPTION 'mixed gap manifest reference mismatch' USING ERRCODE='23505';
    END IF;
    -- Reuse the existing-only exact terminal evidence comparison under
    -- checkpoint/event-key locks. No new review can be inserted.
    status:=identity.record_gap_review(p_org,p_consumer,p_review,p_generation,p_cursor,
        r.observed_cursor,r.observed_high,r.advisory_high,p_events,p_exhaustion,p_durable,
        r.event_ids,r.frames_hex,true);
    IF status IS DISTINCT FROM 'duplicate' THEN
        RAISE EXCEPTION 'gap review not revalidated' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_gap_resolution(organization_id,consumer,generation,review_id,fence_id,
        hold_id,final_cursor,missing_advisory,missing_advisory_high,mixed_suffix,source_high)
    VALUES(p_org,p_consumer,c.generation,p_review,p_fence,p_hold,p_cursor,r.missing_advisory,p_high,has_manifest,r.source_high);
    IF NOT identity.gap_resolution_matches(p_org,p_consumer,c.generation,c.last_advisory,
        c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created) THEN
        RAISE EXCEPTION 'gap resolution evidence mismatch' USING ERRCODE='55000';
    END IF;
    DELETE FROM identity.recovery_incident i WHERE i.organization_id=p_org AND i.consumer=p_consumer
        AND i.generation=c.generation AND i.reason='gap';
    -- The regular seal checks journal contiguity up to the original cursor.
    -- Failure rolls back the immutable audit and incident deletion.
    RETURN identity.seal_recovery_checkpoint(p_org,p_consumer,p_cursor,p_events,p_exhaustion,p_durable);
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_missing_gap_interval(uuid,text,uuid,uuid,uuid,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

-- Preserve the existing single-gap policy and exact signature.
CREATE FUNCTION identity.resolve_gap_and_seal(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
BEGIN
    IF p_cursor IS NULL OR p_cursor<0 OR p_cursor=9223372036854775807 THEN
        RAISE EXCEPTION 'invalid single gap cursor' USING ERRCODE='23514';
    END IF;
    RETURN identity.resolve_missing_gap_interval(p_org,p_consumer,p_review,p_fence,p_hold,
        p_generation,p_cursor,p_cursor+1,p_events,p_exhaustion,p_durable);
END;
$body$;

-- Separate explicit range operation: at least two allocated missing
-- positions, at most 32. It cannot silently substitute a single gap.
CREATE FUNCTION identity.resolve_gap_range_and_seal(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_high bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
BEGIN
    IF p_cursor IS NULL OR p_cursor<0 OR p_high IS NULL OR p_high<=p_cursor
       OR p_high-p_cursor NOT BETWEEN 2 AND 32 THEN
        RAISE EXCEPTION 'invalid missing gap interval' USING ERRCODE='23514';
    END IF;
    RETURN identity.resolve_missing_gap_interval(p_org,p_consumer,p_review,p_fence,p_hold,
        p_generation,p_cursor,p_high,p_events,p_exhaustion,p_durable);
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_gap_range_and_seal(uuid,text,uuid,uuid,uuid,bigint,bigint,bigint,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity.resolve_gap_and_seal(uuid,text,uuid,uuid,uuid,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE TABLE identity.recovery_gap_activation (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>1),
    previous_generation bigint NOT NULL CHECK (previous_generation=generation-1),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL,
    hold_id uuid NOT NULL,
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    FOREIGN KEY (organization_id,consumer,previous_generation)
        REFERENCES identity.recovery_gap_resolution(organization_id,consumer,generation)
);
REVOKE ALL ON identity.recovery_gap_activation FROM PUBLIC;
CREATE TRIGGER recovery_gap_activation_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_gap_activation
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- A retired gap must still have no journal suffix or live incident. Share
-- this boundary between activation, admission and historical projections.
CREATE FUNCTION identity.gap_retired_resolution_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_retired t
        JOIN identity.recovery_checkpoint c ON c.organization_id=t.organization_id
          AND c.consumer=t.consumer AND c.generation>t.generation
        WHERE t.organization_id=p_org AND t.consumer=p_consumer AND t.generation=p_generation
          AND t.pruned_through=t.last_advisory
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_journal j
              WHERE j.organization_id=t.organization_id AND j.consumer=t.consumer AND j.generation=t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_incident i
              WHERE i.organization_id=t.organization_id AND i.consumer=t.consumer AND i.generation=t.generation)
          AND identity.gap_resolution_matches(t.organization_id,t.consumer,t.generation,t.last_advisory,
              t.admission_floor,t.events_created,t.exhaustion_created,t.consumer_created))
$body$;
REVOKE ALL ON FUNCTION identity.gap_retired_resolution_matches(uuid,text,bigint) FROM PUBLIC;

-- Exact activation remains observable after the maintenance hold is released.
CREATE FUNCTION identity.gap_activation_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN identity.recovery_gap_resolution x ON x.organization_id=c.organization_id
          AND x.consumer=c.consumer AND x.generation=c.generation-1
        JOIN identity.recovery_retired t ON t.organization_id=x.organization_id
          AND t.consumer=x.consumer AND t.generation=x.generation
        JOIN identity.recovery_gap_activation a ON a.organization_id=c.organization_id
          AND a.consumer=c.consumer AND a.generation=c.generation
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND a.previous_generation=x.generation AND a.review_id=x.review_id
          AND a.fence_id=x.fence_id AND a.hold_id=x.hold_id
          AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
          AND a.consumer_created=c.consumer_created
          AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
          AND t.consumer_created<>c.consumer_created AND t.pruned_through=t.last_advisory
          AND identity.gap_retired_resolution_matches(t.organization_id,t.consumer,t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_activation z
              WHERE z.organization_id=c.organization_id AND z.consumer=c.consumer AND z.generation=c.generation))
$body$;
REVOKE ALL ON FUNCTION identity.gap_activation_matches(uuid,text,bigint) FROM PUBLIC;

-- Saturation and gap audits remain separate, but both must retain an
-- exact retired boundary with no live journal or incident.
CREATE FUNCTION identity.saturation_resolution_matches(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_floor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_resolution x
        JOIN identity.recovery_review r ON r.organization_id=x.organization_id
          AND r.consumer=x.consumer AND r.review_id=x.review_id
        WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=p_generation
          AND x.final_cursor=p_cursor AND r.generation=x.generation AND r.review_cursor=p_cursor
          AND r.source_high>=p_floor AND r.observed_high BETWEEN r.observed_cursor AND p_cursor
          AND r.events_created=p_events AND r.exhaustion_created=p_exhaustion AND r.consumer_created=p_durable
          AND cardinality(r.event_ids)=r.source_high AND cardinality(r.frames_hex)=r.source_high
          AND cardinality(r.outcomes)=r.source_high
          AND array_ndims(r.event_ids)=1 AND array_ndims(r.frames_hex)=1 AND array_ndims(r.outcomes)=1
          AND array_lower(r.event_ids,1)=1 AND array_lower(r.frames_hex,1)=1 AND array_lower(r.outcomes,1)=1
          AND array_position(r.outcomes,NULL) IS NULL AND r.outcomes <@ ARRAY['applied','quarantined']::text[]
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_resolution g
              WHERE g.organization_id=x.organization_id AND g.consumer=x.consumer AND g.generation=x.generation))
$body$;
REVOKE ALL ON FUNCTION identity.saturation_resolution_matches(uuid,text,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE FUNCTION identity.saturation_retired_resolution_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_retired t
        JOIN identity.recovery_checkpoint c ON c.organization_id=t.organization_id
          AND c.consumer=t.consumer AND c.generation>t.generation
        WHERE t.organization_id=p_org AND t.consumer=p_consumer AND t.generation=p_generation
          AND t.pruned_through=t.last_advisory
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_journal j
              WHERE j.organization_id=t.organization_id AND j.consumer=t.consumer AND j.generation=t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_incident i
              WHERE i.organization_id=t.organization_id AND i.consumer=t.consumer AND i.generation=t.generation)
          AND identity.saturation_resolution_matches(t.organization_id,t.consumer,t.generation,t.last_advisory,
              t.admission_floor,t.events_created,t.exhaustion_created,t.consumer_created))
$body$;
REVOKE ALL ON FUNCTION identity.saturation_retired_resolution_matches(uuid,text,bigint) FROM PUBLIC;

CREATE FUNCTION identity.saturation_activation_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN identity.recovery_resolution x ON x.organization_id=c.organization_id
          AND x.consumer=c.consumer AND x.generation=c.generation-1
        JOIN identity.recovery_retired t ON t.organization_id=x.organization_id
          AND t.consumer=x.consumer AND t.generation=x.generation
        JOIN identity.recovery_activation a ON a.organization_id=c.organization_id
          AND a.consumer=c.consumer AND a.generation=c.generation
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND a.previous_generation=x.generation AND a.review_id=x.review_id AND a.fence_id=x.fence_id
          AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
          AND a.consumer_created=c.consumer_created
          AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
          AND t.consumer_created<>c.consumer_created
          AND identity.saturation_retired_resolution_matches(t.organization_id,t.consumer,t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_activation g
              WHERE g.organization_id=c.organization_id AND g.consumer=c.consumer AND g.generation=c.generation))
$body$;
REVOKE ALL ON FUNCTION identity.saturation_activation_matches(uuid,text,bigint) FROM PUBLIC;

-- Preserve the existing saturation predicate and add the independent gap
-- gate. An absent, conflicting or mismatched activation keeps admission held.
CREATE OR REPLACE FUNCTION identity.recovery_activation_pending(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_resolution x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer
          AND x.generation=CASE WHEN p_generation>1 THEN p_generation-1 ELSE 0 END
          AND NOT identity.saturation_activation_matches(p_org,p_consumer,p_generation))
      OR (EXISTS (SELECT 1 FROM identity.recovery_gap_resolution x
            WHERE x.organization_id=p_org AND x.consumer=p_consumer
              AND x.generation=CASE WHEN p_generation>1 THEN p_generation-1 ELSE 0 END)
          AND NOT identity.gap_activation_matches(p_org,p_consumer,p_generation))
$body$;
REVOKE ALL ON FUNCTION identity.recovery_activation_pending(uuid,text,bigint) FROM PUBLIC;

CREATE FUNCTION identity.activate_gap_generation(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_previous bigint,p_final bigint,
    p_events text,p_exhaustion text,p_durable text,p_missing_high bigint DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    x identity.recovery_gap_resolution%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'gap activation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_previous IS NULL OR p_previous<1 OR p_previous=9223372036854775807
       OR p_final IS NULL OR p_final<0 OR p_final=9223372036854775807
       OR (p_missing_high IS NOT NULL AND (p_missing_high<=p_final OR p_missing_high-p_final NOT BETWEEN 2 AND 32)) THEN
        RAISE EXCEPTION 'invalid gap activation reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
      WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_previous+1 OR c.sealed
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id) THEN
        RAISE EXCEPTION 'gap activation checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO x FROM identity.recovery_gap_resolution q
      JOIN identity.recovery_retired t ON t.organization_id=q.organization_id
        AND t.consumer=q.consumer AND t.generation=q.generation
      WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_previous
        AND t.pruned_through=t.last_advisory
        AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
        AND t.consumer_created<>c.consumer_created
        AND identity.gap_retired_resolution_matches(t.organization_id,t.consumer,t.generation);
    IF NOT FOUND OR x.final_cursor IS DISTINCT FROM p_final THEN
        RAISE EXCEPTION 'gap activation resolution mismatch' USING ERRCODE='55000';
    END IF;
    IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence
       OR x.hold_id IS DISTINCT FROM p_hold
       OR x.missing_advisory_high IS DISTINCT FROM coalesce(p_missing_high,p_final+1) THEN
        RAISE EXCEPTION 'gap activation reference collision' USING ERRCODE='23505';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_gap_activation a
        WHERE a.organization_id=p_org AND a.consumer=p_consumer AND a.generation=c.generation) THEN
        IF NOT identity.gap_activation_matches(p_org,p_consumer,c.generation) THEN
            RAISE EXCEPTION 'gap activation audit mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.maintenance_hold_id IS DISTINCT FROM p_hold OR c.last_advisory<>0 OR c.pruned_through<>0
       OR c.admission_floor<>0 OR c.admission_event IS NOT NULL
       OR EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
            AND a.consumer=p_consumer AND a.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
            AND i.consumer=p_consumer AND i.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
            AND j.consumer=p_consumer AND j.generation=c.generation) THEN
        RAISE EXCEPTION 'fresh gap generation not held or empty' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_gap_activation(organization_id,consumer,generation,previous_generation,
        review_id,fence_id,hold_id,events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,c.generation,p_previous,p_review,p_fence,p_hold,p_events,p_exhaustion,p_durable);
    RETURN 'activated';
END;
$body$;
REVOKE ALL ON FUNCTION identity.activate_gap_generation(uuid,text,uuid,uuid,uuid,bigint,bigint,text,text,text,bigint) FROM PUBLIC;


-- Every intent in the current generation must have exactly one lifecycle
-- state. The pending pointer may not disappear or move past an unresolved
-- intent. Ordinary reservations without an intent remain permitted.
CREATE FUNCTION identity.replay_intents_consistent(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND NOT EXISTS (
            SELECT 1 FROM identity.pending_replay_intent i
            JOIN identity.maintenance_hold h ON h.organization_id=i.organization_id
                AND h.consumer=i.consumer AND h.hold_id=i.hold_id
            LEFT JOIN identity.admission_confirmation a ON a.organization_id=i.organization_id
                AND a.consumer=i.consumer AND a.generation=i.generation AND a.source_sequence=i.source_sequence
            LEFT JOIN identity.admission_cancellation k ON k.organization_id=i.organization_id
                AND k.consumer=i.consumer AND k.generation=i.generation AND k.source_sequence=i.source_sequence
            WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer AND i.generation=c.generation
              AND NOT coalesce(
                i.events_created=c.events_created AND i.exhaustion_created=c.exhaustion_created
                AND i.consumer_created=c.consumer_created AND i.cursor<=c.last_advisory
                AND h.generation>0 AND h.generation<=c.generation
                AND ((h.generation=c.generation AND h.events_created=c.events_created
                    AND h.exhaustion_created=c.exhaustion_created AND h.consumer_created=c.consumer_created)
                    OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                        WHERE t.organization_id=c.organization_id AND t.consumer=c.consumer
                          AND t.generation=h.generation AND t.generation<c.generation
                          AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                          AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
                AND (
                    (a.source_sequence IS NULL AND k.source_sequence IS NULL AND NOT c.sealed
                     AND i.source_sequence>c.admission_floor AND c.admission_sequence=i.source_sequence
                     AND c.admission_event=i.event_id AND c.admission_frame=i.frame
                     AND c.maintenance_hold_id=i.hold_id
                     AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id))
                    OR
                    (i.source_sequence<=c.admission_floor
                     AND (c.admission_sequence IS NULL OR c.admission_sequence>i.source_sequence)
                     AND (
                        (a.source_sequence IS NOT NULL AND k.source_sequence IS NULL
                         AND a.event_id=i.event_id AND a.frame=i.frame
                         AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
                         AND a.consumer_created=c.consumer_created)
                        OR (k.source_sequence IS NOT NULL AND a.source_sequence IS NULL
                         AND k.pending_event=i.event_id AND k.pending_frame=i.frame
                         AND k.events_created=c.events_created AND k.exhaustion_created=c.exhaustion_created
                         AND k.consumer_created=c.consumer_created
                         AND k.occupied_event<>i.event_id
                         AND k.occupied_event<>'00000000-0000-0000-0000-000000000000'
                         AND substring(k.occupied_frame FROM 1 FOR 4)=decode('52534501','hex')
                         AND substring(k.occupied_frame FROM 5 FOR 16)=uuid_send(k.occupied_event)
                         AND substring(k.occupied_frame FROM 21 FOR 16)=uuid_send(c.organization_id)
                         AND substring(k.occupied_frame FROM 37 FOR 1)=decode('01','hex'))
                     ))
                ),false)))
$body$;
REVOKE ALL ON FUNCTION identity.replay_intents_consistent(uuid,text,bigint) FROM PUBLIC;

-- Existing replay intent binds both finalization paths to the original
-- held reservation. No intent preserves the ordinary admission contract.
CREATE FUNCTION identity.pending_replay_matches(p_org uuid,p_consumer text,p_generation bigint,p_sequence bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND c.admission_sequence=p_sequence AND NOT c.sealed
          AND identity.replay_intents_consistent(p_org,p_consumer,p_generation)
          AND NOT EXISTS (
            SELECT 1 FROM identity.pending_replay_intent i
            WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer
              AND i.generation=c.generation AND i.source_sequence=p_sequence
              AND NOT coalesce(i.event_id=c.admission_event AND i.frame=c.admission_frame
                AND i.events_created=c.events_created AND i.exhaustion_created=c.exhaustion_created
                AND i.consumer_created=c.consumer_created AND i.cursor<=c.last_advisory
                AND i.hold_id=c.maintenance_hold_id
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id),false)))
$body$;
REVOKE ALL ON FUNCTION identity.pending_replay_matches(uuid,text,bigint,bigint) FROM PUBLIC;


-- Read only the exact old seal or its immediate current successor. A
-- returned state never performs rotation, activation or hold release.
CREATE FUNCTION identity.inspect_reviewed_rotation(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_review uuid,p_fence uuid,p_hold uuid,
    p_events text,p_exhaustion text,p_durable text,p_new_events text,p_new_exhaustion text,p_new_durable text,
    p_missing_high bigint DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    t identity.recovery_retired%ROWTYPE;
    x identity.recovery_resolution%ROWTYPE;
    g identity.recovery_gap_resolution%ROWTYPE;
    is_gap boolean := p_hold IS NOT NULL;
    activated boolean;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    IF p_generation IS NULL OR p_generation<1 OR p_generation=9223372036854775807
       OR p_cursor IS NULL OR p_cursor<0 OR p_review IS NULL OR p_fence IS NULL
       OR (p_hold IS NOT NULL AND p_cursor=9223372036854775807)
       OR (p_missing_high IS NOT NULL AND (p_hold IS NULL OR p_missing_high<=p_cursor
           OR p_missing_high-p_cursor NOT BETWEEN 2 AND 32))
       OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_new_events IS NULL OR p_new_exhaustion IS NULL OR p_new_durable IS NULL
       OR p_new_events=p_events OR p_new_exhaustion=p_exhaustion OR p_new_durable=p_durable THEN
        RAISE EXCEPTION 'invalid rotation reference' USING ERRCODE='23514';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer;
    IF NOT FOUND OR c.generation NOT IN (p_generation,p_generation+1)
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'rotation checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    IF is_gap THEN
        SELECT q.* INTO g FROM identity.recovery_gap_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR g.final_cursor IS DISTINCT FROM p_cursor THEN
            RAISE EXCEPTION 'gap rotation audit missing' USING ERRCODE='55000';
        END IF;
        IF g.review_id IS DISTINCT FROM p_review OR g.fence_id IS DISTINCT FROM p_fence
           OR g.hold_id IS DISTINCT FROM p_hold
           OR g.missing_advisory_high IS DISTINCT FROM coalesce(p_missing_high,p_cursor+1) THEN
            RAISE EXCEPTION 'rotation reference collision' USING ERRCODE='23505';
        END IF;
    ELSE
        SELECT q.* INTO x FROM identity.recovery_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR x.final_cursor IS DISTINCT FROM p_cursor THEN
            RAISE EXCEPTION 'saturation rotation audit missing' USING ERRCODE='55000';
        END IF;
        IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence THEN
            RAISE EXCEPTION 'rotation reference collision' USING ERRCODE='23505';
        END IF;
    END IF;
    IF c.generation=p_generation THEN
        IF NOT c.sealed OR c.admission_event IS NOT NULL OR c.last_advisory<>p_cursor
           OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR c.consumer_created IS DISTINCT FROM p_durable
           OR identity.recovery_activation_pending(p_org,p_consumer,c.generation)
           OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                      AND i.consumer=p_consumer AND i.generation=c.generation)
           OR EXISTS (SELECT 1 FROM identity.recovery_retired r WHERE r.organization_id=p_org
                      AND r.consumer=p_consumer AND (r.events_created=p_new_events
                          OR r.exhaustion_created=p_new_exhaustion OR r.consumer_created=p_new_durable))
           OR (is_gap AND (c.maintenance_hold_id IS DISTINCT FROM p_hold OR NOT
              identity.gap_resolution_matches(p_org,p_consumer,p_generation,p_cursor,c.admission_floor,
                  p_events,p_exhaustion,p_durable)))
           OR (NOT is_gap AND NOT identity.saturation_resolution_matches(p_org,p_consumer,p_generation,
                  p_cursor,c.admission_floor,p_events,p_exhaustion,p_durable)) THEN
            RAISE EXCEPTION 'sealed rotation boundary mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'sealed';
    END IF;
    SELECT q.* INTO t FROM identity.recovery_retired q WHERE q.organization_id=p_org
        AND q.consumer=p_consumer AND q.generation=p_generation;
    IF NOT FOUND OR t.last_advisory<>p_cursor
       OR t.events_created IS DISTINCT FROM p_events OR t.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR t.consumer_created IS DISTINCT FROM p_durable
       OR c.events_created IS DISTINCT FROM p_new_events OR c.exhaustion_created IS DISTINCT FROM p_new_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_new_durable
       OR (is_gap AND NOT identity.gap_retired_resolution_matches(p_org,p_consumer,p_generation))
       OR (NOT is_gap AND NOT identity.saturation_retired_resolution_matches(p_org,p_consumer,p_generation)) THEN
        RAISE EXCEPTION 'retired rotation boundary mismatch' USING ERRCODE='55000';
    END IF;
    activated:=CASE WHEN is_gap THEN identity.gap_activation_matches(p_org,p_consumer,c.generation)
                    ELSE identity.saturation_activation_matches(p_org,p_consumer,c.generation) END;
    IF activated THEN RETURN 'activated'; END IF;
    IF c.sealed OR c.last_advisory<>0 OR c.pruned_through<>0 OR c.admission_floor<>0 OR c.admission_event IS NOT NULL
       OR (is_gap AND c.maintenance_hold_id IS DISTINCT FROM p_hold)
       OR EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
                  AND a.consumer=p_consumer AND a.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_gap_activation a WHERE a.organization_id=p_org
                  AND a.consumer=p_consumer AND a.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
                  AND j.consumer=p_consumer AND j.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                  AND i.consumer=p_consumer AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'held rotation boundary mismatch' USING ERRCODE='55000';
    END IF;
    RETURN 'rotated_held';
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_reviewed_rotation(uuid,text,bigint,bigint,uuid,uuid,uuid,text,text,text,text,text,text,bigint) FROM PUBLIC;


-- Historical evidence of an activated reviewed rotation whose immediate
-- successor has itself been retired. Never substitute the live boundary.
CREATE FUNCTION identity.inspect_retired_reviewed_rotation(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_review uuid,p_fence uuid,p_hold uuid,
    p_events text,p_exhaustion text,p_durable text,p_new_events text,p_new_exhaustion text,p_new_durable text,
    p_missing_high bigint DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    t identity.recovery_retired%ROWTYPE;
    n identity.recovery_retired%ROWTYPE;
    x identity.recovery_resolution%ROWTYPE;
    g identity.recovery_gap_resolution%ROWTYPE;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    IF p_generation IS NULL OR p_generation<1 OR p_generation=9223372036854775807
       OR p_cursor IS NULL OR p_cursor<0 OR p_review IS NULL OR p_fence IS NULL
       OR (p_hold IS NOT NULL AND p_cursor=9223372036854775807)
       OR (p_missing_high IS NOT NULL AND (p_hold IS NULL OR p_missing_high<=p_cursor
           OR p_missing_high-p_cursor NOT BETWEEN 2 AND 32))
       OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold='00000000-0000-0000-0000-000000000000' THEN
        RAISE EXCEPTION 'invalid historical rotation reference' USING ERRCODE='23514';
    END IF;
    SELECT q.* INTO t FROM identity.recovery_retired q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
    SELECT q.* INTO n FROM identity.recovery_retired q
        JOIN identity.recovery_checkpoint c ON c.organization_id=q.organization_id
            AND c.consumer=q.consumer AND c.generation>q.generation
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation+1;
    IF NOT FOUND OR t.generation IS NULL OR t.last_advisory IS DISTINCT FROM p_cursor
       OR t.events_created IS DISTINCT FROM p_events OR t.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR t.consumer_created IS DISTINCT FROM p_durable
       OR n.events_created IS DISTINCT FROM p_new_events OR n.exhaustion_created IS DISTINCT FROM p_new_exhaustion
       OR n.consumer_created IS DISTINCT FROM p_new_durable
       OR t.events_created=n.events_created OR t.exhaustion_created=n.exhaustion_created
       OR t.consumer_created=n.consumer_created OR n.pruned_through<>n.last_advisory
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
                  AND j.consumer=p_consumer AND j.generation=n.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                  AND i.consumer=p_consumer AND i.generation=n.generation) THEN
        RAISE EXCEPTION 'historical rotation boundary mismatch' USING ERRCODE='55000';
    END IF;
    IF p_hold IS NULL THEN
        SELECT q.* INTO x FROM identity.recovery_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR NOT identity.saturation_retired_resolution_matches(p_org,p_consumer,p_generation) THEN
            RAISE EXCEPTION 'historical saturation audit mismatch' USING ERRCODE='55000';
        END IF;
        IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence THEN
            RAISE EXCEPTION 'historical rotation reference collision' USING ERRCODE='23505';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
            AND a.consumer=p_consumer AND a.generation=n.generation AND a.previous_generation=x.generation
            AND a.review_id=x.review_id AND a.fence_id=x.fence_id AND a.events_created=n.events_created
            AND a.exhaustion_created=n.exhaustion_created AND a.consumer_created=n.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.recovery_gap_activation a WHERE a.organization_id=p_org
                      AND a.consumer=p_consumer AND a.generation=n.generation) THEN
            RAISE EXCEPTION 'historical saturation activation mismatch' USING ERRCODE='55000';
        END IF;
    ELSE
        SELECT q.* INTO g FROM identity.recovery_gap_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR NOT identity.gap_retired_resolution_matches(p_org,p_consumer,p_generation) THEN
            RAISE EXCEPTION 'historical gap audit mismatch' USING ERRCODE='55000';
        END IF;
        IF g.review_id IS DISTINCT FROM p_review OR g.fence_id IS DISTINCT FROM p_fence
           OR g.hold_id IS DISTINCT FROM p_hold
           OR g.missing_advisory_high IS DISTINCT FROM coalesce(p_missing_high,p_cursor+1) THEN
            RAISE EXCEPTION 'historical rotation reference collision' USING ERRCODE='23505';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM identity.recovery_gap_activation a WHERE a.organization_id=p_org
            AND a.consumer=p_consumer AND a.generation=n.generation AND a.previous_generation=g.generation
            AND a.review_id=g.review_id AND a.fence_id=g.fence_id AND a.hold_id=g.hold_id
            AND a.events_created=n.events_created AND a.exhaustion_created=n.exhaustion_created
            AND a.consumer_created=n.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
                      AND a.consumer=p_consumer AND a.generation=n.generation) THEN
            RAISE EXCEPTION 'historical gap activation mismatch' USING ERRCODE='55000';
        END IF;
    END IF;
    RETURN 'activated';
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_retired_reviewed_rotation(uuid,text,bigint,bigint,uuid,uuid,uuid,text,text,text,text,text,text,bigint) FROM PUBLIC;
 OR p_ids[seq::integer] IS NULL
               OR seq=ANY(seen_sources) OR p_ids[seq::integer]=ANY(seen_ids) THEN RETURN false; END IF;
            advisory:=convert_from(decode(body,'hex'),'UTF8')::jsonb;
            IF jsonb_typeof(advisory) IS DISTINCT FROM 'object'
               OR advisory->>'type' IS DISTINCT FROM 'io.nats.jetstream.advisory.v1.max_deliver'
               OR advisory->>'stream' IS DISTINCT FROM 'EVENTS'
               OR advisory->>'consumer' IS DISTINCT FROM 'IDENTITY'
               OR advisory->'deliveries' IS DISTINCT FROM to_jsonb(5)
               OR advisory->'stream_seq' IS DISTINCT FROM to_jsonb(seq) THEN RETURN false; END IF;
            seen_sources:=array_append(seen_sources,seq);
            seen_ids:=array_append(seen_ids,p_ids[seq::integer]);
        END IF;
    END LOOP;
    RETURN cardinality(seen_sources)>0;
EXCEPTION WHEN data_exception THEN RETURN false;
END;
$body$;
REVOKE ALL ON FUNCTION identity.mixed_gap_entries_valid(bigint[],text[],text[],bigint) FROM PUBLIC;

CREATE FUNCTION identity.mixed_gap_manifest_matches(
    p_org uuid,p_consumer text,p_generation bigint,p_review uuid,p_fence uuid,p_hold uuid,
    p_cursor bigint,p_high bigint
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_mixed_gap_manifest m
        JOIN identity.recovery_gap_review r ON r.organization_id=m.organization_id
            AND r.consumer=m.consumer AND r.review_id=m.review_id
        WHERE m.organization_id=p_org AND m.consumer=p_consumer AND m.generation=p_generation
          AND m.review_id=p_review AND m.fence_id=p_fence AND m.hold_id=p_hold
          AND m.original_cursor=p_cursor AND m.advisory_high=p_high
          AND r.generation=m.generation AND r.missing_advisory-1=m.original_cursor
          AND r.advisory_high=m.advisory_high AND r.observed_cursor=m.original_cursor
          AND r.observed_high BETWEEN r.missing_advisory AND r.advisory_high
          AND identity.mixed_gap_entries_valid(m.source_sequences,m.advisory_frames_hex,r.event_ids,
              m.advisory_high-m.original_cursor))
$body$;
REVOKE ALL ON FUNCTION identity.mixed_gap_manifest_matches(uuid,text,bigint,uuid,uuid,uuid,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION identity.record_mixed_gap_manifest(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_high bigint,p_events text,p_exhaustion text,p_durable text,p_sources bigint[],p_bodies text[]
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    r identity.recovery_gap_review%ROWTYPE;
    prior identity.recovery_mixed_gap_manifest%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'manifest requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_generation IS NULL OR p_generation<1 OR p_cursor IS NULL OR p_cursor<0
       OR p_high IS NULL OR p_high<=p_cursor OR p_high-p_cursor NOT BETWEEN 2 AND 32 THEN
        RAISE EXCEPTION 'invalid mixed gap reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.generation IS DISTINCT FROM p_generation
       OR c.last_advisory IS DISTINCT FROM p_cursor OR c.admission_event IS NOT NULL
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable OR c.maintenance_hold_id IS DISTINCT FROM p_hold
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation)
       OR identity.recovery_activation_pending(p_org,p_consumer,c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                  AND i.consumer=p_consumer AND i.generation=c.generation AND i.reason<>'gap') THEN
        RAISE EXCEPTION 'mixed gap checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO r FROM identity.recovery_gap_review q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.review_id=p_review;
    IF NOT FOUND OR r.generation<>c.generation OR r.missing_advisory-1<>p_cursor OR r.advisory_high<>p_high THEN
        RAISE EXCEPTION 'mixed gap source review mismatch' USING ERRCODE='55000';
    END IF;
    IF NOT identity.mixed_gap_entries_valid(p_sources,p_bodies,r.event_ids,p_high-p_cursor) THEN
        RAISE EXCEPTION 'invalid mixed gap evidence' USING ERRCODE='23514';
    END IF;
    IF identity.record_gap_review(p_org,p_consumer,p_review,p_generation,p_cursor,
        r.observed_cursor,r.observed_high,r.advisory_high,p_events,p_exhaustion,p_durable,
        r.event_ids,r.frames_hex,true) IS DISTINCT FROM 'duplicate' THEN
        RAISE EXCEPTION 'mixed gap review not revalidated' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO prior FROM identity.recovery_mixed_gap_manifest q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
    IF FOUND THEN
        IF prior.review_id IS DISTINCT FROM p_review OR prior.fence_id IS DISTINCT FROM p_fence
           OR prior.hold_id IS DISTINCT FROM p_hold OR prior.original_cursor IS DISTINCT FROM p_cursor
           OR prior.advisory_high IS DISTINCT FROM p_high OR prior.source_sequences IS DISTINCT FROM p_sources
           OR prior.advisory_frames_hex IS DISTINCT FROM p_bodies THEN
            RAISE EXCEPTION 'mixed gap manifest collision' USING ERRCODE='23505';
        END IF;
        RETURN 'duplicate';
    END IF;
    INSERT INTO identity.recovery_mixed_gap_manifest(organization_id,consumer,generation,review_id,fence_id,
        hold_id,original_cursor,advisory_high,source_sequences,advisory_frames_hex)
    VALUES(p_org,p_consumer,p_generation,p_review,p_fence,p_hold,p_cursor,p_high,p_sources,p_bodies);
    RETURN 'recorded';
END;
$body$;
REVOKE ALL ON FUNCTION identity.record_mixed_gap_manifest(uuid,text,uuid,uuid,uuid,bigint,bigint,bigint,text,text,text,bigint[],text[]) FROM PUBLIC;

-- One explicit cleanup observation. It revalidates the original source
-- review under the checkpoint lock but never writes an outcome or grants
-- an external broker fence. Caller repeats this around the broker read.
CREATE FUNCTION identity.inspect_mixed_gap_cleanup(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_sequence bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS json
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    m identity.recovery_mixed_gap_manifest%ROWTYPE;
    r identity.recovery_gap_review%ROWTYPE;
    slot integer;
    source bigint;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'cleanup observation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_sequence IS NULL OR p_sequence<=0 OR p_review IS NULL OR p_fence IS NULL OR p_hold IS NULL THEN
        RAISE EXCEPTION 'invalid mixed cleanup reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.sealed OR c.admission_event IS NOT NULL OR c.maintenance_hold_id IS DISTINCT FROM p_hold
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation)
       OR identity.recovery_activation_pending(p_org,p_consumer,c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                  AND i.consumer=p_consumer AND i.generation=c.generation AND i.reason<>'gap') THEN
        RAISE EXCEPTION 'mixed cleanup checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO m FROM identity.recovery_mixed_gap_manifest q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=c.generation;
    IF NOT FOUND OR NOT identity.mixed_gap_manifest_matches(p_org,p_consumer,c.generation,p_review,p_fence,p_hold,
        c.last_advisory,m.advisory_high) OR p_sequence<=c.last_advisory OR p_sequence>m.advisory_high THEN
        RAISE EXCEPTION 'mixed cleanup manifest mismatch' USING ERRCODE='55000';
    END IF;
    slot:=(p_sequence-c.last_advisory)::integer;
    source:=m.source_sequences[slot];
    IF source IS NULL OR source<=0 THEN
        RAISE EXCEPTION 'mixed cleanup requires originally retained advisory' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO r FROM identity.recovery_gap_review q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.review_id=p_review;
    IF NOT FOUND OR identity.record_gap_review(p_org,p_consumer,p_review,c.generation,c.last_advisory,
        r.observed_cursor,r.observed_high,r.advisory_high,p_events,p_exhaustion,p_durable,
        r.event_ids,r.frames_hex,true) IS DISTINCT FROM 'duplicate' THEN
        RAISE EXCEPTION 'mixed cleanup source review mismatch' USING ERRCODE='55000';
    END IF;
    RETURN json_build_object('generation',c.generation,'cursor',c.last_advisory,'high',m.advisory_high,
        'source_high',r.source_high,'source_sequence',source,'advisory_hex',m.advisory_frames_hex[slot],
        'source_hex',r.frames_hex[source::integer],'source_sequences',m.source_sequences,
        'advisory_frames_hex',m.advisory_frames_hex,'source_frames_hex',r.frames_hex);
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_mixed_gap_cleanup(uuid,text,uuid,uuid,uuid,bigint,text,text,text) FROM PUBLIC;

CREATE TABLE identity.recovery_gap_resolution (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>0),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL CHECK (fence_id<>'00000000-0000-0000-0000-000000000000'),
    hold_id uuid NOT NULL,
    final_cursor bigint NOT NULL CHECK (final_cursor>=0),
    missing_advisory bigint NOT NULL CHECK (missing_advisory>0 AND missing_advisory-1=final_cursor),
    missing_advisory_high bigint NOT NULL CHECK (missing_advisory_high>=missing_advisory
        AND missing_advisory_high-missing_advisory BETWEEN 0 AND 31),
    mixed_suffix boolean NOT NULL,
    source_high bigint NOT NULL CHECK (source_high BETWEEN 1 AND 32),
    resolved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    UNIQUE (organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer,review_id)
        REFERENCES identity.recovery_gap_review(organization_id,consumer,review_id),
    FOREIGN KEY (organization_id,consumer,hold_id)
        REFERENCES identity.maintenance_hold(organization_id,consumer,hold_id)
);
REVOKE ALL ON identity.recovery_gap_resolution FROM PUBLIC;
CREATE TRIGGER recovery_gap_resolution_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_gap_resolution
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- Shared immutable evidence comparison against a named generation boundary.
-- Does not observe live broker state or re-authorize a maintenance action.
CREATE FUNCTION identity.gap_resolution_matches(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_floor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_gap_resolution x
        JOIN identity.recovery_gap_review r ON r.organization_id=x.organization_id
          AND r.consumer=x.consumer AND r.review_id=x.review_id
        JOIN identity.maintenance_hold h ON h.organization_id=x.organization_id
          AND h.consumer=x.consumer AND h.hold_id=x.hold_id
        WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=p_generation
          AND x.final_cursor=p_cursor AND x.missing_advisory-1=p_cursor
          AND x.source_high>=p_floor AND x.source_high=r.source_high
          AND r.generation=x.generation AND r.missing_advisory=x.missing_advisory
          AND r.advisory_high=x.missing_advisory_high
          AND x.missing_advisory_high>=x.missing_advisory
          AND x.missing_advisory_high-x.missing_advisory BETWEEN 0 AND 31
          AND r.observed_high BETWEEN x.missing_advisory AND x.missing_advisory_high
          AND r.observed_cursor=x.final_cursor
          AND r.events_created=p_events AND r.exhaustion_created=p_exhaustion AND r.consumer_created=p_durable
          AND cardinality(r.event_ids)=x.source_high AND cardinality(r.frames_hex)=x.source_high
          AND cardinality(r.outcomes)=x.source_high
          AND array_ndims(r.event_ids)=1 AND array_ndims(r.frames_hex)=1 AND array_ndims(r.outcomes)=1
          AND array_lower(r.event_ids,1)=1 AND array_lower(r.frames_hex,1)=1 AND array_lower(r.outcomes,1)=1
          AND array_position(r.outcomes,NULL) IS NULL AND r.outcomes <@ ARRAY['applied','quarantined']::text[]
          AND ((h.generation=x.generation AND h.events_created=p_events
                  AND h.exhaustion_created=p_exhaustion AND h.consumer_created=p_durable)
              OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                  WHERE t.organization_id=x.organization_id AND t.consumer=x.consumer
                    AND t.generation=h.generation AND t.generation<x.generation
                    AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                    AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_resolution z
              WHERE z.organization_id=x.organization_id AND z.consumer=x.consumer AND z.generation=x.generation))
$body$;
REVOKE ALL ON FUNCTION identity.gap_resolution_matches(uuid,text,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

-- Trusted operator must maintain independent external fencing and prove the
-- exact pinned source and consumer drain, with no retained advisory suffix.
-- Shared trusted-owner seal implementation. p_high is an explicit
-- attestation that EVERY allocated advisory after p_cursor through that
-- bound is absent, independently verified by the scoped broker adapter.
-- The old cursor is never advanced and no missing identity is invented.
CREATE FUNCTION identity.resolve_missing_gap_interval(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_high bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    r identity.recovery_gap_review%ROWTYPE;
    prior identity.recovery_gap_resolution%ROWTYPE;
    status text;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'gap resolution requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_generation IS NULL OR p_generation<1 OR p_cursor IS NULL OR p_cursor<0
       OR p_cursor=9223372036854775807 OR p_high IS NULL OR p_high<=p_cursor
       OR p_high-p_cursor NOT BETWEEN 1 AND 32 THEN
        RAISE EXCEPTION 'invalid gap resolution reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_generation OR c.last_advisory IS DISTINCT FROM p_cursor
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable OR c.admission_event IS NOT NULL
       OR c.maintenance_hold_id IS DISTINCT FROM p_hold
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR identity.recovery_activation_pending(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'gap resolution checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO prior FROM identity.recovery_gap_resolution q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=c.generation;
    IF FOUND THEN
        IF prior.review_id IS DISTINCT FROM p_review OR prior.fence_id IS DISTINCT FROM p_fence
           OR prior.hold_id IS DISTINCT FROM p_hold OR prior.final_cursor IS DISTINCT FROM p_cursor
           OR prior.missing_advisory_high IS DISTINCT FROM p_high THEN
            RAISE EXCEPTION 'gap resolution collision' USING ERRCODE='23505';
        END IF;
        IF NOT c.sealed OR NOT identity.gap_resolution_matches(p_org,p_consumer,c.generation,c.last_advisory,
                c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                AND i.consumer=p_consumer AND i.generation=c.generation) THEN
            RAISE EXCEPTION 'gap resolution state mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.sealed OR EXISTS (SELECT 1 FROM identity.recovery_resolution x WHERE x.organization_id=p_org
           AND x.consumer=p_consumer AND x.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
           AND i.consumer=p_consumer AND i.generation=c.generation AND i.reason<>'gap') THEN
        RAISE EXCEPTION 'another resolution or incident blocks gap seal' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO r FROM identity.recovery_gap_review q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.review_id=p_review;
    IF NOT FOUND OR r.generation<>c.generation OR r.missing_advisory-1<>p_cursor
       OR r.advisory_high<>p_high OR r.observed_high NOT BETWEEN r.missing_advisory AND p_high
       OR r.source_high<c.admission_floor THEN
        RAISE EXCEPTION 'missing gap interval review mismatch' USING ERRCODE='55000';
    END IF;
    -- Reuse the existing-only exact terminal evidence comparison under
    -- checkpoint/event-key locks. No new review can be inserted.
    status:=identity.record_gap_review(p_org,p_consumer,p_review,p_generation,p_cursor,
        r.observed_cursor,r.observed_high,r.advisory_high,p_events,p_exhaustion,p_durable,
        r.event_ids,r.frames_hex,true);
    IF status IS DISTINCT FROM 'duplicate' THEN
        RAISE EXCEPTION 'gap review not revalidated' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_gap_resolution(organization_id,consumer,generation,review_id,fence_id,
        hold_id,final_cursor,missing_advisory,missing_advisory_high,source_high)
    VALUES(p_org,p_consumer,c.generation,p_review,p_fence,p_hold,p_cursor,r.missing_advisory,p_high,r.source_high);
    IF NOT identity.gap_resolution_matches(p_org,p_consumer,c.generation,c.last_advisory,
        c.admission_floor,c.events_created,c.exhaustion_created,c.consumer_created) THEN
        RAISE EXCEPTION 'gap resolution evidence mismatch' USING ERRCODE='55000';
    END IF;
    DELETE FROM identity.recovery_incident i WHERE i.organization_id=p_org AND i.consumer=p_consumer
        AND i.generation=c.generation AND i.reason='gap';
    -- The regular seal checks journal contiguity up to the original cursor.
    -- Failure rolls back the immutable audit and incident deletion.
    RETURN identity.seal_recovery_checkpoint(p_org,p_consumer,p_cursor,p_events,p_exhaustion,p_durable);
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_missing_gap_interval(uuid,text,uuid,uuid,uuid,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

-- Preserve the existing single-gap policy and exact signature.
CREATE FUNCTION identity.resolve_gap_and_seal(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
BEGIN
    IF p_cursor IS NULL OR p_cursor<0 OR p_cursor=9223372036854775807 THEN
        RAISE EXCEPTION 'invalid single gap cursor' USING ERRCODE='23514';
    END IF;
    RETURN identity.resolve_missing_gap_interval(p_org,p_consumer,p_review,p_fence,p_hold,
        p_generation,p_cursor,p_cursor+1,p_events,p_exhaustion,p_durable);
END;
$body$;

-- Separate explicit range operation: at least two allocated missing
-- positions, at most 32. It cannot silently substitute a single gap.
CREATE FUNCTION identity.resolve_gap_range_and_seal(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_generation bigint,p_cursor bigint,
    p_high bigint,p_events text,p_exhaustion text,p_durable text
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
BEGIN
    IF p_cursor IS NULL OR p_cursor<0 OR p_high IS NULL OR p_high<=p_cursor
       OR p_high-p_cursor NOT BETWEEN 2 AND 32 THEN
        RAISE EXCEPTION 'invalid missing gap interval' USING ERRCODE='23514';
    END IF;
    RETURN identity.resolve_missing_gap_interval(p_org,p_consumer,p_review,p_fence,p_hold,
        p_generation,p_cursor,p_high,p_events,p_exhaustion,p_durable);
END;
$body$;
REVOKE ALL ON FUNCTION identity.resolve_gap_range_and_seal(uuid,text,uuid,uuid,uuid,bigint,bigint,bigint,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity.resolve_gap_and_seal(uuid,text,uuid,uuid,uuid,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE TABLE identity.recovery_gap_activation (
    organization_id uuid NOT NULL,
    consumer text COLLATE "C" NOT NULL,
    generation bigint NOT NULL CHECK (generation>1),
    previous_generation bigint NOT NULL CHECK (previous_generation=generation-1),
    review_id uuid NOT NULL,
    fence_id uuid NOT NULL,
    hold_id uuid NOT NULL,
    events_created text NOT NULL,
    exhaustion_created text NOT NULL,
    consumer_created text NOT NULL,
    activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,consumer,generation),
    FOREIGN KEY (organization_id,consumer,previous_generation)
        REFERENCES identity.recovery_gap_resolution(organization_id,consumer,generation)
);
REVOKE ALL ON identity.recovery_gap_activation FROM PUBLIC;
CREATE TRIGGER recovery_gap_activation_append_only
    BEFORE UPDATE OR DELETE OR TRUNCATE ON identity.recovery_gap_activation
    FOR EACH STATEMENT EXECUTE FUNCTION identity.reject_recovery_review_mutation();

-- A retired gap must still have no journal suffix or live incident. Share
-- this boundary between activation, admission and historical projections.
CREATE FUNCTION identity.gap_retired_resolution_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_retired t
        JOIN identity.recovery_checkpoint c ON c.organization_id=t.organization_id
          AND c.consumer=t.consumer AND c.generation>t.generation
        WHERE t.organization_id=p_org AND t.consumer=p_consumer AND t.generation=p_generation
          AND t.pruned_through=t.last_advisory
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_journal j
              WHERE j.organization_id=t.organization_id AND j.consumer=t.consumer AND j.generation=t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_incident i
              WHERE i.organization_id=t.organization_id AND i.consumer=t.consumer AND i.generation=t.generation)
          AND identity.gap_resolution_matches(t.organization_id,t.consumer,t.generation,t.last_advisory,
              t.admission_floor,t.events_created,t.exhaustion_created,t.consumer_created))
$body$;
REVOKE ALL ON FUNCTION identity.gap_retired_resolution_matches(uuid,text,bigint) FROM PUBLIC;

-- Exact activation remains observable after the maintenance hold is released.
CREATE FUNCTION identity.gap_activation_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN identity.recovery_gap_resolution x ON x.organization_id=c.organization_id
          AND x.consumer=c.consumer AND x.generation=c.generation-1
        JOIN identity.recovery_retired t ON t.organization_id=x.organization_id
          AND t.consumer=x.consumer AND t.generation=x.generation
        JOIN identity.recovery_gap_activation a ON a.organization_id=c.organization_id
          AND a.consumer=c.consumer AND a.generation=c.generation
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND a.previous_generation=x.generation AND a.review_id=x.review_id
          AND a.fence_id=x.fence_id AND a.hold_id=x.hold_id
          AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
          AND a.consumer_created=c.consumer_created
          AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
          AND t.consumer_created<>c.consumer_created AND t.pruned_through=t.last_advisory
          AND identity.gap_retired_resolution_matches(t.organization_id,t.consumer,t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_activation z
              WHERE z.organization_id=c.organization_id AND z.consumer=c.consumer AND z.generation=c.generation))
$body$;
REVOKE ALL ON FUNCTION identity.gap_activation_matches(uuid,text,bigint) FROM PUBLIC;

-- Saturation and gap audits remain separate, but both must retain an
-- exact retired boundary with no live journal or incident.
CREATE FUNCTION identity.saturation_resolution_matches(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_floor bigint,
    p_events text,p_exhaustion text,p_durable text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_resolution x
        JOIN identity.recovery_review r ON r.organization_id=x.organization_id
          AND r.consumer=x.consumer AND r.review_id=x.review_id
        WHERE x.organization_id=p_org AND x.consumer=p_consumer AND x.generation=p_generation
          AND x.final_cursor=p_cursor AND r.generation=x.generation AND r.review_cursor=p_cursor
          AND r.source_high>=p_floor AND r.observed_high BETWEEN r.observed_cursor AND p_cursor
          AND r.events_created=p_events AND r.exhaustion_created=p_exhaustion AND r.consumer_created=p_durable
          AND cardinality(r.event_ids)=r.source_high AND cardinality(r.frames_hex)=r.source_high
          AND cardinality(r.outcomes)=r.source_high
          AND array_ndims(r.event_ids)=1 AND array_ndims(r.frames_hex)=1 AND array_ndims(r.outcomes)=1
          AND array_lower(r.event_ids,1)=1 AND array_lower(r.frames_hex,1)=1 AND array_lower(r.outcomes,1)=1
          AND array_position(r.outcomes,NULL) IS NULL AND r.outcomes <@ ARRAY['applied','quarantined']::text[]
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_resolution g
              WHERE g.organization_id=x.organization_id AND g.consumer=x.consumer AND g.generation=x.generation))
$body$;
REVOKE ALL ON FUNCTION identity.saturation_resolution_matches(uuid,text,bigint,bigint,bigint,text,text,text) FROM PUBLIC;

CREATE FUNCTION identity.saturation_retired_resolution_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_retired t
        JOIN identity.recovery_checkpoint c ON c.organization_id=t.organization_id
          AND c.consumer=t.consumer AND c.generation>t.generation
        WHERE t.organization_id=p_org AND t.consumer=p_consumer AND t.generation=p_generation
          AND t.pruned_through=t.last_advisory
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_journal j
              WHERE j.organization_id=t.organization_id AND j.consumer=t.consumer AND j.generation=t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_incident i
              WHERE i.organization_id=t.organization_id AND i.consumer=t.consumer AND i.generation=t.generation)
          AND identity.saturation_resolution_matches(t.organization_id,t.consumer,t.generation,t.last_advisory,
              t.admission_floor,t.events_created,t.exhaustion_created,t.consumer_created))
$body$;
REVOKE ALL ON FUNCTION identity.saturation_retired_resolution_matches(uuid,text,bigint) FROM PUBLIC;

CREATE FUNCTION identity.saturation_activation_matches(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN identity.recovery_resolution x ON x.organization_id=c.organization_id
          AND x.consumer=c.consumer AND x.generation=c.generation-1
        JOIN identity.recovery_retired t ON t.organization_id=x.organization_id
          AND t.consumer=x.consumer AND t.generation=x.generation
        JOIN identity.recovery_activation a ON a.organization_id=c.organization_id
          AND a.consumer=c.consumer AND a.generation=c.generation
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND a.previous_generation=x.generation AND a.review_id=x.review_id AND a.fence_id=x.fence_id
          AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
          AND a.consumer_created=c.consumer_created
          AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
          AND t.consumer_created<>c.consumer_created
          AND identity.saturation_retired_resolution_matches(t.organization_id,t.consumer,t.generation)
          AND NOT EXISTS (SELECT 1 FROM identity.recovery_gap_activation g
              WHERE g.organization_id=c.organization_id AND g.consumer=c.consumer AND g.generation=c.generation))
$body$;
REVOKE ALL ON FUNCTION identity.saturation_activation_matches(uuid,text,bigint) FROM PUBLIC;

-- Preserve the existing saturation predicate and add the independent gap
-- gate. An absent, conflicting or mismatched activation keeps admission held.
CREATE OR REPLACE FUNCTION identity.recovery_activation_pending(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_resolution x
        WHERE x.organization_id=p_org AND x.consumer=p_consumer
          AND x.generation=CASE WHEN p_generation>1 THEN p_generation-1 ELSE 0 END
          AND NOT identity.saturation_activation_matches(p_org,p_consumer,p_generation))
      OR (EXISTS (SELECT 1 FROM identity.recovery_gap_resolution x
            WHERE x.organization_id=p_org AND x.consumer=p_consumer
              AND x.generation=CASE WHEN p_generation>1 THEN p_generation-1 ELSE 0 END)
          AND NOT identity.gap_activation_matches(p_org,p_consumer,p_generation))
$body$;
REVOKE ALL ON FUNCTION identity.recovery_activation_pending(uuid,text,bigint) FROM PUBLIC;

CREATE FUNCTION identity.activate_gap_generation(
    p_org uuid,p_consumer text,p_review uuid,p_fence uuid,p_hold uuid,p_previous bigint,p_final bigint,
    p_events text,p_exhaustion text,p_durable text,p_missing_high bigint DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    x identity.recovery_gap_resolution%ROWTYPE;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'gap activation requires read committed' USING ERRCODE='25000';
    END IF;
    IF p_review IS NULL OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence IS NULL OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold IS NULL OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_previous IS NULL OR p_previous<1 OR p_previous=9223372036854775807
       OR p_final IS NULL OR p_final<0 OR p_final=9223372036854775807
       OR (p_missing_high IS NOT NULL AND (p_missing_high<=p_final OR p_missing_high-p_final NOT BETWEEN 2 AND 32)) THEN
        RAISE EXCEPTION 'invalid gap activation reference' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
      WHERE q.organization_id=p_org AND q.consumer=p_consumer FOR UPDATE;
    IF NOT FOUND OR c.generation IS DISTINCT FROM p_previous+1 OR c.sealed
       OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_durable
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id) THEN
        RAISE EXCEPTION 'gap activation checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    SELECT q.* INTO x FROM identity.recovery_gap_resolution q
      JOIN identity.recovery_retired t ON t.organization_id=q.organization_id
        AND t.consumer=q.consumer AND t.generation=q.generation
      WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_previous
        AND t.pruned_through=t.last_advisory
        AND t.events_created<>c.events_created AND t.exhaustion_created<>c.exhaustion_created
        AND t.consumer_created<>c.consumer_created
        AND identity.gap_retired_resolution_matches(t.organization_id,t.consumer,t.generation);
    IF NOT FOUND OR x.final_cursor IS DISTINCT FROM p_final THEN
        RAISE EXCEPTION 'gap activation resolution mismatch' USING ERRCODE='55000';
    END IF;
    IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence
       OR x.hold_id IS DISTINCT FROM p_hold
       OR x.missing_advisory_high IS DISTINCT FROM coalesce(p_missing_high,p_final+1) THEN
        RAISE EXCEPTION 'gap activation reference collision' USING ERRCODE='23505';
    END IF;
    IF EXISTS (SELECT 1 FROM identity.recovery_gap_activation a
        WHERE a.organization_id=p_org AND a.consumer=p_consumer AND a.generation=c.generation) THEN
        IF NOT identity.gap_activation_matches(p_org,p_consumer,c.generation) THEN
            RAISE EXCEPTION 'gap activation audit mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'duplicate';
    END IF;
    IF c.maintenance_hold_id IS DISTINCT FROM p_hold OR c.last_advisory<>0 OR c.pruned_through<>0
       OR c.admission_floor<>0 OR c.admission_event IS NOT NULL
       OR EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
            AND a.consumer=p_consumer AND a.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
            AND i.consumer=p_consumer AND i.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
            AND j.consumer=p_consumer AND j.generation=c.generation) THEN
        RAISE EXCEPTION 'fresh gap generation not held or empty' USING ERRCODE='55000';
    END IF;
    INSERT INTO identity.recovery_gap_activation(organization_id,consumer,generation,previous_generation,
        review_id,fence_id,hold_id,events_created,exhaustion_created,consumer_created)
    VALUES(p_org,p_consumer,c.generation,p_previous,p_review,p_fence,p_hold,p_events,p_exhaustion,p_durable);
    RETURN 'activated';
END;
$body$;
REVOKE ALL ON FUNCTION identity.activate_gap_generation(uuid,text,uuid,uuid,uuid,bigint,bigint,text,text,text,bigint) FROM PUBLIC;


-- Every intent in the current generation must have exactly one lifecycle
-- state. The pending pointer may not disappear or move past an unresolved
-- intent. Ordinary reservations without an intent remain permitted.
CREATE FUNCTION identity.replay_intents_consistent(p_org uuid,p_consumer text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        JOIN r_suite.organization_identity m ON m.singleton AND m.organization_id=c.organization_id
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND NOT EXISTS (
            SELECT 1 FROM identity.pending_replay_intent i
            JOIN identity.maintenance_hold h ON h.organization_id=i.organization_id
                AND h.consumer=i.consumer AND h.hold_id=i.hold_id
            LEFT JOIN identity.admission_confirmation a ON a.organization_id=i.organization_id
                AND a.consumer=i.consumer AND a.generation=i.generation AND a.source_sequence=i.source_sequence
            LEFT JOIN identity.admission_cancellation k ON k.organization_id=i.organization_id
                AND k.consumer=i.consumer AND k.generation=i.generation AND k.source_sequence=i.source_sequence
            WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer AND i.generation=c.generation
              AND NOT coalesce(
                i.events_created=c.events_created AND i.exhaustion_created=c.exhaustion_created
                AND i.consumer_created=c.consumer_created AND i.cursor<=c.last_advisory
                AND h.generation>0 AND h.generation<=c.generation
                AND ((h.generation=c.generation AND h.events_created=c.events_created
                    AND h.exhaustion_created=c.exhaustion_created AND h.consumer_created=c.consumer_created)
                    OR EXISTS (SELECT 1 FROM identity.recovery_retired t
                        WHERE t.organization_id=c.organization_id AND t.consumer=c.consumer
                          AND t.generation=h.generation AND t.generation<c.generation
                          AND t.events_created=h.events_created AND t.exhaustion_created=h.exhaustion_created
                          AND t.consumer_created=h.consumer_created AND t.pruned_through=t.last_advisory))
                AND (
                    (a.source_sequence IS NULL AND k.source_sequence IS NULL AND NOT c.sealed
                     AND i.source_sequence>c.admission_floor AND c.admission_sequence=i.source_sequence
                     AND c.admission_event=i.event_id AND c.admission_frame=i.frame
                     AND c.maintenance_hold_id=i.hold_id
                     AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id))
                    OR
                    (i.source_sequence<=c.admission_floor
                     AND (c.admission_sequence IS NULL OR c.admission_sequence>i.source_sequence)
                     AND (
                        (a.source_sequence IS NOT NULL AND k.source_sequence IS NULL
                         AND a.event_id=i.event_id AND a.frame=i.frame
                         AND a.events_created=c.events_created AND a.exhaustion_created=c.exhaustion_created
                         AND a.consumer_created=c.consumer_created)
                        OR (k.source_sequence IS NOT NULL AND a.source_sequence IS NULL
                         AND k.pending_event=i.event_id AND k.pending_frame=i.frame
                         AND k.events_created=c.events_created AND k.exhaustion_created=c.exhaustion_created
                         AND k.consumer_created=c.consumer_created
                         AND k.occupied_event<>i.event_id
                         AND k.occupied_event<>'00000000-0000-0000-0000-000000000000'
                         AND substring(k.occupied_frame FROM 1 FOR 4)=decode('52534501','hex')
                         AND substring(k.occupied_frame FROM 5 FOR 16)=uuid_send(k.occupied_event)
                         AND substring(k.occupied_frame FROM 21 FOR 16)=uuid_send(c.organization_id)
                         AND substring(k.occupied_frame FROM 37 FOR 1)=decode('01','hex'))
                     ))
                ),false)))
$body$;
REVOKE ALL ON FUNCTION identity.replay_intents_consistent(uuid,text,bigint) FROM PUBLIC;

-- Existing replay intent binds both finalization paths to the original
-- held reservation. No intent preserves the ordinary admission contract.
CREATE FUNCTION identity.pending_replay_matches(p_org uuid,p_consumer text,p_generation bigint,p_sequence bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
    SELECT EXISTS (
        SELECT 1 FROM identity.recovery_checkpoint c
        WHERE c.organization_id=p_org AND c.consumer=p_consumer AND c.generation=p_generation
          AND c.admission_sequence=p_sequence AND NOT c.sealed
          AND identity.replay_intents_consistent(p_org,p_consumer,p_generation)
          AND NOT EXISTS (
            SELECT 1 FROM identity.pending_replay_intent i
            WHERE i.organization_id=c.organization_id AND i.consumer=c.consumer
              AND i.generation=c.generation AND i.source_sequence=p_sequence
              AND NOT coalesce(i.event_id=c.admission_event AND i.frame=c.admission_frame
                AND i.events_created=c.events_created AND i.exhaustion_created=c.exhaustion_created
                AND i.consumer_created=c.consumer_created AND i.cursor<=c.last_advisory
                AND i.hold_id=c.maintenance_hold_id
                AND identity.maintenance_openings_consistent(c.organization_id,c.consumer,c.maintenance_hold_id),false)))
$body$;
REVOKE ALL ON FUNCTION identity.pending_replay_matches(uuid,text,bigint,bigint) FROM PUBLIC;


-- Read only the exact old seal or its immediate current successor. A
-- returned state never performs rotation, activation or hold release.
CREATE FUNCTION identity.inspect_reviewed_rotation(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_review uuid,p_fence uuid,p_hold uuid,
    p_events text,p_exhaustion text,p_durable text,p_new_events text,p_new_exhaustion text,p_new_durable text,
    p_missing_high bigint DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    c identity.recovery_checkpoint%ROWTYPE;
    t identity.recovery_retired%ROWTYPE;
    x identity.recovery_resolution%ROWTYPE;
    g identity.recovery_gap_resolution%ROWTYPE;
    is_gap boolean := p_hold IS NOT NULL;
    activated boolean;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    IF p_generation IS NULL OR p_generation<1 OR p_generation=9223372036854775807
       OR p_cursor IS NULL OR p_cursor<0 OR p_review IS NULL OR p_fence IS NULL
       OR (p_hold IS NOT NULL AND p_cursor=9223372036854775807)
       OR (p_missing_high IS NOT NULL AND (p_hold IS NULL OR p_missing_high<=p_cursor
           OR p_missing_high-p_cursor NOT BETWEEN 2 AND 32))
       OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold='00000000-0000-0000-0000-000000000000'
       OR p_new_events IS NULL OR p_new_exhaustion IS NULL OR p_new_durable IS NULL
       OR p_new_events=p_events OR p_new_exhaustion=p_exhaustion OR p_new_durable=p_durable THEN
        RAISE EXCEPTION 'invalid rotation reference' USING ERRCODE='23514';
    END IF;
    SELECT q.* INTO c FROM identity.recovery_checkpoint q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer;
    IF NOT FOUND OR c.generation NOT IN (p_generation,p_generation+1)
       OR NOT identity.maintenance_openings_consistent(p_org,p_consumer,c.maintenance_hold_id)
       OR NOT identity.replay_intents_consistent(p_org,p_consumer,c.generation) THEN
        RAISE EXCEPTION 'rotation checkpoint mismatch' USING ERRCODE='55000';
    END IF;
    IF is_gap THEN
        SELECT q.* INTO g FROM identity.recovery_gap_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR g.final_cursor IS DISTINCT FROM p_cursor THEN
            RAISE EXCEPTION 'gap rotation audit missing' USING ERRCODE='55000';
        END IF;
        IF g.review_id IS DISTINCT FROM p_review OR g.fence_id IS DISTINCT FROM p_fence
           OR g.hold_id IS DISTINCT FROM p_hold
           OR g.missing_advisory_high IS DISTINCT FROM coalesce(p_missing_high,p_cursor+1) THEN
            RAISE EXCEPTION 'rotation reference collision' USING ERRCODE='23505';
        END IF;
    ELSE
        SELECT q.* INTO x FROM identity.recovery_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR x.final_cursor IS DISTINCT FROM p_cursor THEN
            RAISE EXCEPTION 'saturation rotation audit missing' USING ERRCODE='55000';
        END IF;
        IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence THEN
            RAISE EXCEPTION 'rotation reference collision' USING ERRCODE='23505';
        END IF;
    END IF;
    IF c.generation=p_generation THEN
        IF NOT c.sealed OR c.admission_event IS NOT NULL OR c.last_advisory<>p_cursor
           OR c.events_created IS DISTINCT FROM p_events OR c.exhaustion_created IS DISTINCT FROM p_exhaustion
           OR c.consumer_created IS DISTINCT FROM p_durable
           OR identity.recovery_activation_pending(p_org,p_consumer,c.generation)
           OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                      AND i.consumer=p_consumer AND i.generation=c.generation)
           OR EXISTS (SELECT 1 FROM identity.recovery_retired r WHERE r.organization_id=p_org
                      AND r.consumer=p_consumer AND (r.events_created=p_new_events
                          OR r.exhaustion_created=p_new_exhaustion OR r.consumer_created=p_new_durable))
           OR (is_gap AND (c.maintenance_hold_id IS DISTINCT FROM p_hold OR NOT
              identity.gap_resolution_matches(p_org,p_consumer,p_generation,p_cursor,c.admission_floor,
                  p_events,p_exhaustion,p_durable)))
           OR (NOT is_gap AND NOT identity.saturation_resolution_matches(p_org,p_consumer,p_generation,
                  p_cursor,c.admission_floor,p_events,p_exhaustion,p_durable)) THEN
            RAISE EXCEPTION 'sealed rotation boundary mismatch' USING ERRCODE='55000';
        END IF;
        RETURN 'sealed';
    END IF;
    SELECT q.* INTO t FROM identity.recovery_retired q WHERE q.organization_id=p_org
        AND q.consumer=p_consumer AND q.generation=p_generation;
    IF NOT FOUND OR t.last_advisory<>p_cursor
       OR t.events_created IS DISTINCT FROM p_events OR t.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR t.consumer_created IS DISTINCT FROM p_durable
       OR c.events_created IS DISTINCT FROM p_new_events OR c.exhaustion_created IS DISTINCT FROM p_new_exhaustion
       OR c.consumer_created IS DISTINCT FROM p_new_durable
       OR (is_gap AND NOT identity.gap_retired_resolution_matches(p_org,p_consumer,p_generation))
       OR (NOT is_gap AND NOT identity.saturation_retired_resolution_matches(p_org,p_consumer,p_generation)) THEN
        RAISE EXCEPTION 'retired rotation boundary mismatch' USING ERRCODE='55000';
    END IF;
    activated:=CASE WHEN is_gap THEN identity.gap_activation_matches(p_org,p_consumer,c.generation)
                    ELSE identity.saturation_activation_matches(p_org,p_consumer,c.generation) END;
    IF activated THEN RETURN 'activated'; END IF;
    IF c.sealed OR c.last_advisory<>0 OR c.pruned_through<>0 OR c.admission_floor<>0 OR c.admission_event IS NOT NULL
       OR (is_gap AND c.maintenance_hold_id IS DISTINCT FROM p_hold)
       OR EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
                  AND a.consumer=p_consumer AND a.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_gap_activation a WHERE a.organization_id=p_org
                  AND a.consumer=p_consumer AND a.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
                  AND j.consumer=p_consumer AND j.generation=c.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                  AND i.consumer=p_consumer AND i.generation=c.generation) THEN
        RAISE EXCEPTION 'held rotation boundary mismatch' USING ERRCODE='55000';
    END IF;
    RETURN 'rotated_held';
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_reviewed_rotation(uuid,text,bigint,bigint,uuid,uuid,uuid,text,text,text,text,text,text,bigint) FROM PUBLIC;


-- Historical evidence of an activated reviewed rotation whose immediate
-- successor has itself been retired. Never substitute the live boundary.
CREATE FUNCTION identity.inspect_retired_reviewed_rotation(
    p_org uuid,p_consumer text,p_generation bigint,p_cursor bigint,p_review uuid,p_fence uuid,p_hold uuid,
    p_events text,p_exhaustion text,p_durable text,p_new_events text,p_new_exhaustion text,p_new_durable text,
    p_missing_high bigint DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $body$
DECLARE
    t identity.recovery_retired%ROWTYPE;
    n identity.recovery_retired%ROWTYPE;
    x identity.recovery_resolution%ROWTYPE;
    g identity.recovery_gap_resolution%ROWTYPE;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM r_suite.organization_identity
                   WHERE singleton AND organization_id=p_org) THEN
        RAISE EXCEPTION 'foreign recovery scope' USING ERRCODE='23503';
    END IF;
    IF p_generation IS NULL OR p_generation<1 OR p_generation=9223372036854775807
       OR p_cursor IS NULL OR p_cursor<0 OR p_review IS NULL OR p_fence IS NULL
       OR (p_hold IS NOT NULL AND p_cursor=9223372036854775807)
       OR (p_missing_high IS NOT NULL AND (p_hold IS NULL OR p_missing_high<=p_cursor
           OR p_missing_high-p_cursor NOT BETWEEN 2 AND 32))
       OR p_review='00000000-0000-0000-0000-000000000000'
       OR p_fence='00000000-0000-0000-0000-000000000000'
       OR p_hold='00000000-0000-0000-0000-000000000000' THEN
        RAISE EXCEPTION 'invalid historical rotation reference' USING ERRCODE='23514';
    END IF;
    SELECT q.* INTO t FROM identity.recovery_retired q
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
    SELECT q.* INTO n FROM identity.recovery_retired q
        JOIN identity.recovery_checkpoint c ON c.organization_id=q.organization_id
            AND c.consumer=q.consumer AND c.generation>q.generation
        WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation+1;
    IF NOT FOUND OR t.generation IS NULL OR t.last_advisory IS DISTINCT FROM p_cursor
       OR t.events_created IS DISTINCT FROM p_events OR t.exhaustion_created IS DISTINCT FROM p_exhaustion
       OR t.consumer_created IS DISTINCT FROM p_durable
       OR n.events_created IS DISTINCT FROM p_new_events OR n.exhaustion_created IS DISTINCT FROM p_new_exhaustion
       OR n.consumer_created IS DISTINCT FROM p_new_durable
       OR t.events_created=n.events_created OR t.exhaustion_created=n.exhaustion_created
       OR t.consumer_created=n.consumer_created OR n.pruned_through<>n.last_advisory
       OR EXISTS (SELECT 1 FROM identity.recovery_journal j WHERE j.organization_id=p_org
                  AND j.consumer=p_consumer AND j.generation=n.generation)
       OR EXISTS (SELECT 1 FROM identity.recovery_incident i WHERE i.organization_id=p_org
                  AND i.consumer=p_consumer AND i.generation=n.generation) THEN
        RAISE EXCEPTION 'historical rotation boundary mismatch' USING ERRCODE='55000';
    END IF;
    IF p_hold IS NULL THEN
        SELECT q.* INTO x FROM identity.recovery_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR NOT identity.saturation_retired_resolution_matches(p_org,p_consumer,p_generation) THEN
            RAISE EXCEPTION 'historical saturation audit mismatch' USING ERRCODE='55000';
        END IF;
        IF x.review_id IS DISTINCT FROM p_review OR x.fence_id IS DISTINCT FROM p_fence THEN
            RAISE EXCEPTION 'historical rotation reference collision' USING ERRCODE='23505';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
            AND a.consumer=p_consumer AND a.generation=n.generation AND a.previous_generation=x.generation
            AND a.review_id=x.review_id AND a.fence_id=x.fence_id AND a.events_created=n.events_created
            AND a.exhaustion_created=n.exhaustion_created AND a.consumer_created=n.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.recovery_gap_activation a WHERE a.organization_id=p_org
                      AND a.consumer=p_consumer AND a.generation=n.generation) THEN
            RAISE EXCEPTION 'historical saturation activation mismatch' USING ERRCODE='55000';
        END IF;
    ELSE
        SELECT q.* INTO g FROM identity.recovery_gap_resolution q
            WHERE q.organization_id=p_org AND q.consumer=p_consumer AND q.generation=p_generation;
        IF NOT FOUND OR NOT identity.gap_retired_resolution_matches(p_org,p_consumer,p_generation) THEN
            RAISE EXCEPTION 'historical gap audit mismatch' USING ERRCODE='55000';
        END IF;
        IF g.review_id IS DISTINCT FROM p_review OR g.fence_id IS DISTINCT FROM p_fence
           OR g.hold_id IS DISTINCT FROM p_hold
           OR g.missing_advisory_high IS DISTINCT FROM coalesce(p_missing_high,p_cursor+1) THEN
            RAISE EXCEPTION 'historical rotation reference collision' USING ERRCODE='23505';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM identity.recovery_gap_activation a WHERE a.organization_id=p_org
            AND a.consumer=p_consumer AND a.generation=n.generation AND a.previous_generation=g.generation
            AND a.review_id=g.review_id AND a.fence_id=g.fence_id AND a.hold_id=g.hold_id
            AND a.events_created=n.events_created AND a.exhaustion_created=n.exhaustion_created
            AND a.consumer_created=n.consumer_created)
           OR EXISTS (SELECT 1 FROM identity.recovery_activation a WHERE a.organization_id=p_org
                      AND a.consumer=p_consumer AND a.generation=n.generation) THEN
            RAISE EXCEPTION 'historical gap activation mismatch' USING ERRCODE='55000';
        END IF;
    END IF;
    RETURN 'activated';
END;
$body$;
REVOKE ALL ON FUNCTION identity.inspect_retired_reviewed_rotation(uuid,text,bigint,bigint,uuid,uuid,uuid,text,text,text,text,text,text,bigint) FROM PUBLIC;
