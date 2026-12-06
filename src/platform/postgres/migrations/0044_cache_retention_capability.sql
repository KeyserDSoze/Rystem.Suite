-- Allow an explicitly enrolled retention-only login without owner credentials.
-- Keep the existing fixed limits, fully qualified table, and pg_catalog search path.
-- No role is created or enrolled by this migration: the trusted bootstrap and
-- owner must explicitly grant CONNECT, schema USAGE and this one capability.
ALTER FUNCTION identity.prune_delivered_cache_invalidations() SECURITY DEFINER;
REVOKE ALL ON FUNCTION identity.prune_delivered_cache_invalidations()
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
