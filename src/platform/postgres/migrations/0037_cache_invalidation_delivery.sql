-- Persistent delivery state for immutable organization-summary cache requests.
ALTER TABLE identity.cache_invalidation_outbox
    ADD COLUMN generation bigint NOT NULL DEFAULT 0 CHECK (generation>=0),
    ADD COLUMN available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN lease_until timestamptz,
    ADD COLUMN delivered_at timestamptz,
    ADD CONSTRAINT cache_delivery_state CHECK (
        (lease_until IS NULL OR generation>0)
        AND (delivered_at IS NULL OR lease_until IS NULL)
    );
CREATE INDEX cache_invalidation_pending
    ON identity.cache_invalidation_outbox(available_at,event_id)
    WHERE delivered_at IS NULL;

-- One short transaction claims one currently eligible row. Event IDs are not
-- commit-order watermarks. Expired claims are eligible for a new generation.
CREATE FUNCTION identity.claim_cache_invalidation()
RETURNS TABLE(event_id bigint,generation bigint,organization_id uuid,
              application text,namespace text,resource_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    v_id bigint;
    v_now timestamptz;
BEGIN
    SELECT q.event_id INTO v_id
      FROM identity.cache_invalidation_outbox q
      WHERE q.delivered_at IS NULL AND q.available_at<=clock_timestamp()
        AND (q.lease_until IS NULL OR q.lease_until<=clock_timestamp())
      ORDER BY q.available_at,q.event_id
      LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    v_now := clock_timestamp();
    RETURN QUERY
        UPDATE identity.cache_invalidation_outbox q
        SET generation=q.generation+1,lease_until=v_now+interval '30 seconds'
        WHERE q.event_id=v_id
        RETURNING q.event_id,q.generation,q.organization_id,
                  q.application,q.namespace,q.resource_id;
END;
$$;

-- Check expiration after obtaining the row lock, not before a possible wait.
-- A stale generation cannot acknowledge or reschedule a newer claim.
CREATE FUNCTION identity.finish_cache_invalidation(
    p_event_id bigint,p_generation bigint,p_success boolean
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    v_row identity.cache_invalidation_outbox%ROWTYPE;
    v_now timestamptz;
BEGIN
    IF p_event_id IS NULL OR p_generation IS NULL OR p_generation<=0
        OR p_success IS NULL THEN RETURN false; END IF;
    SELECT q.* INTO v_row FROM identity.cache_invalidation_outbox q
        WHERE q.event_id=p_event_id FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    v_now := clock_timestamp();
    IF v_row.delivered_at IS NOT NULL OR v_row.generation<>p_generation
        OR v_row.lease_until IS NULL OR v_row.lease_until<=v_now
        THEN RETURN false; END IF;
    IF p_success THEN
        UPDATE identity.cache_invalidation_outbox
            SET delivered_at=v_now,lease_until=NULL WHERE event_id=p_event_id;
    ELSE
        UPDATE identity.cache_invalidation_outbox
            SET available_at=v_now+interval '5 seconds',lease_until=NULL
            WHERE event_id=p_event_id;
    END IF;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION identity.claim_cache_invalidation(),
    identity.finish_cache_invalidation(bigint,bigint,boolean)
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
GRANT EXECUTE ON FUNCTION identity.claim_cache_invalidation(),
    identity.finish_cache_invalidation(bigint,bigint,boolean)
    TO rsuite_catalog_worker;
