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
        AND consumer ~ '^[a-z][a-z0-9]*(-[a-z0-9]+)*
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
),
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
