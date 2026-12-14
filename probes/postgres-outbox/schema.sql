-- Isolated candidate only: not part of the organization migration registry.
-- The trusted fixture owner represents a future scoped storage adapter.
CREATE TABLE identity.event_outbox (
    organization_id uuid NOT NULL REFERENCES r_suite.organization_identity(organization_id),
    event_id uuid PRIMARY KEY CHECK(event_id <> '00000000-0000-0000-0000-000000000000'),
    frame bytea NOT NULL CHECK(
        octet_length(frame) BETWEEN 53 AND 65636
        AND substring(frame FROM 1 FOR 4)=decode('52534501','hex')
        AND substring(frame FROM 5 FOR 16)=uuid_send(event_id)
        AND substring(frame FROM 21 FOR 16)=uuid_send(organization_id)
        AND substring(frame FROM 37 FOR 1)=decode('01','hex')
    ),
    state text NOT NULL DEFAULT 'pending',
    due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    generation bigint NOT NULL DEFAULT 0 CHECK(generation>=0),
    lease_until timestamptz,
    broker_sequence bigint,
    published_at timestamptz,
    CHECK (
        (state='pending' AND lease_until IS NULL AND broker_sequence IS NULL AND published_at IS NULL)
        OR (state='leased' AND generation>0 AND lease_until IS NOT NULL
            AND broker_sequence IS NULL AND published_at IS NULL)
        OR (state='published' AND generation>0 AND lease_until IS NULL
            AND broker_sequence IS NOT NULL AND broker_sequence>0 AND published_at IS NOT NULL)
    )
);
REVOKE ALL ON identity.event_outbox FROM PUBLIC;
CREATE INDEX event_outbox_pending ON identity.event_outbox(organization_id,due_at,event_id)
    WHERE state='pending';
CREATE INDEX event_outbox_leased ON identity.event_outbox(organization_id,lease_until,event_id)
    WHERE state='leased';

CREATE FUNCTION identity.claim_outbox(p_org uuid, p_seconds integer)
RETURNS SETOF identity.event_outbox
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
    WITH stamp AS MATERIALIZED (SELECT clock_timestamp() AS at),
    chosen AS (
        SELECT o.event_id FROM identity.event_outbox o CROSS JOIN stamp s
        WHERE o.organization_id=p_org AND p_seconds BETWEEN 1 AND 300
          AND o.generation<9223372036854775807
          AND ((o.state='pending' AND o.due_at<=s.at)
               OR (o.state='leased' AND o.lease_until<=s.at))
        ORDER BY o.due_at,o.event_id
        LIMIT 1 FOR UPDATE OF o SKIP LOCKED
    )
    UPDATE identity.event_outbox o
       SET state='leased',generation=o.generation+1,
           lease_until=clock_timestamp()+make_interval(secs=>p_seconds)
      FROM chosen c CROSS JOIN stamp s
     WHERE o.event_id=c.event_id AND o.organization_id=p_org
    RETURNING o.*
$$;
REVOKE ALL ON FUNCTION identity.claim_outbox(uuid,integer) FROM PUBLIC;

CREATE FUNCTION identity.release_outbox(p_org uuid, p_id uuid, p_generation bigint, p_delay integer)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    stored identity.event_outbox%ROWTYPE;
BEGIN
    IF p_generation IS NULL OR p_generation<=0 OR p_delay IS NULL OR p_delay NOT BETWEEN 0 AND 86400 THEN
        RETURN false;
    END IF;
    -- The lease may expire while waiting on an unchanged tuple.
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id FOR UPDATE;
    IF NOT FOUND OR stored.generation IS DISTINCT FROM p_generation
       OR stored.state IS DISTINCT FROM 'leased'
       OR stored.lease_until IS NULL OR stored.lease_until<=clock_timestamp() THEN
        RETURN false;
    END IF;
    UPDATE identity.event_outbox SET state='pending',lease_until=NULL,
        due_at=clock_timestamp()+make_interval(secs=>p_delay)
        WHERE organization_id=p_org AND event_id=p_id AND generation=p_generation
          AND state='leased' AND lease_until>clock_timestamp();
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION identity.release_outbox(uuid,uuid,bigint,integer) FROM PUBLIC;

-- Caller must already have validated a correlated scope-bound broker receipt.
-- Sequence alone is not broker authentication or proof of consumer completion.
CREATE FUNCTION identity.complete_outbox(p_org uuid, p_id uuid, p_generation bigint, p_sequence bigint)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    stored identity.event_outbox%ROWTYPE;
BEGIN
    IF p_generation IS NULL OR p_generation<=0 OR p_sequence IS NULL OR p_sequence<=0 THEN
        RETURN false;
    END IF;
    -- The lease may expire while waiting on an unchanged tuple.
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id FOR UPDATE;
    IF NOT FOUND OR stored.generation IS DISTINCT FROM p_generation
       OR stored.state IS DISTINCT FROM 'leased'
       OR stored.lease_until IS NULL OR stored.lease_until<=clock_timestamp() THEN
        RETURN false;
    END IF;
    UPDATE identity.event_outbox SET state='published',lease_until=NULL,broker_sequence=p_sequence,
        published_at=clock_timestamp()
        WHERE organization_id=p_org AND event_id=p_id AND generation=p_generation
          AND state='leased' AND lease_until>clock_timestamp();
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION identity.complete_outbox(uuid,uuid,bigint,bigint) FROM PUBLIC;


-- Exact durable publication observation, not broker or consumer evidence.
-- Absence does not establish that the event was never sent.
CREATE FUNCTION identity.inspect_outbox_publication(p_org uuid,p_id uuid,p_frame bytea)
RETURNS TABLE(generation bigint,broker_sequence bigint)
LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    stored identity.event_outbox%ROWTYPE;
BEGIN
    SELECT o.* INTO stored FROM identity.event_outbox o
        WHERE o.organization_id=p_org AND o.event_id=p_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF stored.frame IS DISTINCT FROM p_frame THEN
        RAISE EXCEPTION 'outbox publication frame collision' USING ERRCODE='23505';
    END IF;
    IF stored.state='published' THEN
        RETURN QUERY SELECT stored.generation,stored.broker_sequence;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION identity.inspect_outbox_publication(uuid,uuid,bytea) FROM PUBLIC;
