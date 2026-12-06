-- Bound retry pressure without dropping unacknowledged requests.
-- Preserve the existing function signature, owner and execute grants.
CREATE OR REPLACE FUNCTION identity.finish_cache_invalidation(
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
            SET available_at=v_now+make_interval(secs=>
                LEAST(300,5*(1 << LEAST(v_row.generation-1,6)::integer))),
                lease_until=NULL
            WHERE event_id=p_event_id;
    END IF;
    RETURN true;
END;
$$;
