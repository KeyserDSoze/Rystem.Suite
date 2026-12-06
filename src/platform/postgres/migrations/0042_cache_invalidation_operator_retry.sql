-- Offline, targeted retry acceleration. Never discard an undelivered event.
CREATE FUNCTION identity.expedite_cache_invalidation(
    p_event_id bigint,p_generation bigint
) RETURNS boolean
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    v_row identity.cache_invalidation_outbox%ROWTYPE;
    v_now timestamptz;
BEGIN
    IF p_event_id IS NULL OR p_event_id<=0 OR p_generation IS NULL
        OR p_generation<7 OR p_generation=9223372036854775807
        THEN RETURN false; END IF;
    SELECT q.* INTO v_row FROM identity.cache_invalidation_outbox q
        WHERE q.event_id=p_event_id FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    -- Evaluate readiness after acquiring the lock, not before a concurrent claim.
    v_now := clock_timestamp();
    IF v_row.generation<>p_generation OR v_row.delivered_at IS NOT NULL
        OR v_row.lease_until IS NOT NULL OR v_row.available_at<=v_now
        THEN RETURN false; END IF;
    UPDATE identity.cache_invalidation_outbox
        SET available_at=v_now WHERE event_id=p_event_id;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION identity.expedite_cache_invalidation(bigint,bigint)
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
