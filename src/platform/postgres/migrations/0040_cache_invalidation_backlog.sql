-- Offline operational snapshot; no organization IDs or cache contents.
-- Ready includes expired leases that are eligible for a new claim.
CREATE FUNCTION identity.cache_invalidation_backlog()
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
            WHERE q.available_at<=statement_timestamp()
              AND (q.lease_until IS NULL OR q.lease_until<=statement_timestamp())),
        count(*) FILTER (
            WHERE q.available_at>statement_timestamp()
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
REVOKE ALL ON FUNCTION identity.cache_invalidation_backlog()
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
