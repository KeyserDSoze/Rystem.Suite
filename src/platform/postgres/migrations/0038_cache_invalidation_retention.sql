-- Retention applies only to acknowledged non-security cache invalidations.
-- Never use event age as a substitute for confirmed delivery.
CREATE INDEX cache_invalidation_delivered_retention
    ON identity.cache_invalidation_outbox(delivered_at,event_id)
    WHERE delivered_at IS NOT NULL AND lease_until IS NULL;

-- Offline trusted owner maintenance, not a worker or runtime capability.
-- Fixed limits avoid caller-controlled retention or unbounded delete batches.
CREATE FUNCTION identity.prune_delivered_cache_invalidations()
RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $$
DECLARE
    v_cutoff timestamptz := clock_timestamp()-interval '168 hours';
    v_count bigint;
BEGIN
    WITH eligible AS (
        SELECT q.event_id
        FROM identity.cache_invalidation_outbox q
        WHERE q.delivered_at<v_cutoff AND q.lease_until IS NULL
        ORDER BY q.delivered_at,q.event_id
        LIMIT 1000 FOR UPDATE SKIP LOCKED
    )
    DELETE FROM identity.cache_invalidation_outbox q
    USING eligible e
    WHERE q.event_id=e.event_id AND q.delivered_at<v_cutoff
        AND q.lease_until IS NULL;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;
REVOKE ALL ON FUNCTION identity.prune_delivered_cache_invalidations()
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
