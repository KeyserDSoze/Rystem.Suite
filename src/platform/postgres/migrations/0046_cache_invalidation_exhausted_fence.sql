-- A bigint-max delivery fence cannot be incremented. Preserve the row and
-- any live lease, but never let it overflow or starve unrelated claims.
CREATE OR REPLACE FUNCTION identity.claim_cache_invalidation()
RETURNS TABLE(event_id bigint,generation bigint,organization_id uuid,
              application text,namespace text,resource_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    v_id bigint;
    v_now timestamptz;
BEGIN
    SELECT q.event_id INTO v_id
      FROM identity.cache_invalidation_outbox q
      WHERE q.delivered_at IS NULL AND q.generation<9223372036854775807
        AND q.available_at<=clock_timestamp()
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

-- Preserve the existing backlog result signature. Ready and delayed now
-- describe only rows that can receive another generation; lease counts
-- remain independent of claimability. A live final lease can still finish.
CREATE OR REPLACE FUNCTION identity.cache_invalidation_backlog()
RETURNS TABLE(
    pending_count bigint,
    ready_count bigint,
    delayed_count bigint,
    active_lease_count bigint,
    expired_lease_count bigint,
    high_generation_count bigint,
    oldest_pending_age_seconds bigint,
    max_generation bigint
)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
    SELECT count(*),
        count(*) FILTER (
            WHERE q.generation<9223372036854775807
              AND q.available_at<=statement_timestamp()
              AND (q.lease_until IS NULL OR q.lease_until<=statement_timestamp())),
        count(*) FILTER (
            WHERE q.generation<9223372036854775807
              AND q.available_at>statement_timestamp()
              AND (q.lease_until IS NULL OR q.lease_until<=statement_timestamp())),
        count(*) FILTER (WHERE q.lease_until>statement_timestamp()),
        count(*) FILTER (WHERE q.lease_until<=statement_timestamp()),
        count(*) FILTER (WHERE q.generation>=7),
        CASE WHEN count(*)=0 THEN NULL
             ELSE greatest(0,floor(extract(epoch FROM statement_timestamp()-min(q.occurred_at))))::bigint
        END,
        coalesce(max(q.generation),0)
    FROM identity.cache_invalidation_outbox q
    WHERE q.delivered_at IS NULL;
$$;

-- Count stranded final-generation rows, including delayed ones, but not a
-- still-live final lease that can be acknowledged. No identifiers exposed.
CREATE FUNCTION identity.cache_invalidation_exhausted_count()
RETURNS bigint
LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog AS $$
    SELECT count(*)
    FROM identity.cache_invalidation_outbox q
    WHERE q.delivered_at IS NULL AND q.generation=9223372036854775807
      AND (q.lease_until IS NULL OR q.lease_until<=statement_timestamp());
$$;
REVOKE ALL ON FUNCTION identity.cache_invalidation_exhausted_count()
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
